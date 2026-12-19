use std::time::{Duration, Instant};

use crate::card::CardInfo;
use crate::device::{Slot, SlotGroup};
use crate::error::{Error, Result};
use crate::protocol::{Command, Response};
use crate::transport::Transport;
use crate::xmodem::{self, XmodemConfig};

/// Timeout settings for a device session.
#[derive(Debug, Clone, Copy)]
pub struct DeviceTimeouts {
    /// Maximum time to wait for the first byte of a response.
    pub response: Duration,
    /// How long to wait for more chunks once a response has started arriving.
    pub idle: Duration,
}

impl Default for DeviceTimeouts {
    fn default() -> Self {
        Self {
            response: Duration::from_millis(3000),
            idle: Duration::from_millis(150),
        }
    }
}

/// High-level protocol session over any [`Transport`].
///
/// All command framing and response handling lives here, independent of
/// whether the bytes travel over USB serial, classic Bluetooth, or BLE.
pub struct Device<T: Transport> {
    transport: T,
    timeouts: DeviceTimeouts,
}

impl<T: Transport> Device<T> {
    /// Create a device session with default timeouts.
    pub fn new(transport: T) -> Self {
        Self::with_timeouts(transport, DeviceTimeouts::default())
    }

    /// Create a device session with custom timeouts.
    pub fn with_timeouts(transport: T, timeouts: DeviceTimeouts) -> Self {
        Self {
            transport,
            timeouts,
        }
    }

    /// Borrow the underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrow the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consume the session and return the underlying transport.
    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Send a command and read its complete text response.
    pub fn query(&mut self, command: &Command) -> Result<Response> {
        self.transport.write_all(&command.to_wire())?;
        self.transport.flush()?;
        self.read_response()
    }

    /// Send a command and require a successful status code.
    pub fn execute(&mut self, command: &Command) -> Result<Response> {
        let response = self.query(command)?;
        response.ensure_success()?;
        Ok(response)
    }

    /// Read one complete text response from the transport.
    pub fn read_response(&mut self) -> Result<Response> {
        let deadline = Instant::now() + self.timeouts.response;
        let mut raw = Vec::new();
        let mut last_rx: Option<Instant> = None;
        let mut buf = [0u8; 1024];

        loop {
            let now = Instant::now();
            if now >= deadline {
                if raw.is_empty() {
                    return Err(Error::Timeout);
                }
                break;
            }

            let wait = match last_rx {
                None => deadline - now,
                Some(last) => {
                    let idle_deadline = last + self.timeouts.idle;
                    if now >= idle_deadline {
                        break;
                    }
                    (idle_deadline - now).min(deadline - now)
                }
            };

            let count = self.transport.read(&mut buf, wait)?;
            if count == 0 {
                if raw.is_empty() {
                    return Err(Error::Timeout);
                }
                break;
            }

            raw.extend_from_slice(&buf[..count]);
            last_rx = Some(Instant::now());
        }

        Response::parse(&raw)
    }

    /// Query firmware/device version information.
    pub fn info(&mut self) -> Result<String> {
        let response = self.execute(&Command::Init)?;
        Ok(response.data)
    }

    /// Query the raw `SETTING?` value.
    pub fn active_slot_setting(&mut self) -> Result<u8> {
        let response = self.execute(&Command::GetSlot)?;
        parse_u8(&response.data, "SETTING?")
    }

    /// Select the active slot.
    pub fn set_slot(&mut self, slot: Slot) -> Result<Response> {
        self.execute(&Command::SelectSlot(slot))
    }

    /// Query the raw `groups?` value.
    pub fn slot_group(&mut self) -> Result<u8> {
        let response = self.execute(&Command::GetGroup)?;
        parse_u8(&response.data, "groups?")
    }

    /// Select the active slot group.
    pub fn set_group(&mut self, group: SlotGroup) -> Result<Response> {
        self.execute(&Command::SelectGroup(group))
    }

    /// Query the raw `UID?` payload.
    pub fn uid_raw(&mut self) -> Result<String> {
        let response = self.execute(&Command::GetUid)?;
        Ok(response.data)
    }

    /// Set the card UID.
    pub fn set_uid(&mut self, uid: &str) -> Result<Response> {
        self.execute(&Command::SetUid(uid.to_owned()))
    }

    /// Query the emulation configuration.
    pub fn config(&mut self) -> Result<String> {
        let response = self.execute(&Command::GetConfig)?;
        Ok(response.data)
    }

    /// Query the UID size.
    pub fn uid_size(&mut self) -> Result<u32> {
        let response = self.execute(&Command::GetUidSize)?;
        parse_u32(&response.data, "UIDSIZE?")
    }

    /// Identify a physical card placed on the antenna (`IDENTIFY`).
    pub fn identify_card(&mut self) -> Result<CardInfo> {
        let response = self.execute(&Command::Identify)?;
        CardInfo::parse(&response.data)
    }

    /// Query the memory size.
    pub fn memory_size(&mut self) -> Result<u32> {
        let response = self.execute(&Command::GetMemorySize)?;
        parse_u32(&response.data, "MEMSIZE?")
    }

    /// Clear the active slot.
    pub fn clear_active_slot(&mut self) -> Result<Response> {
        self.execute(&Command::ClearActiveSlot)
    }

    /// Clear the detection log.
    pub fn clear_detection_log(&mut self) -> Result<Response> {
        self.execute(&Command::ClearDetectionLog)
    }

    /// Download the active slot dump via XMODEM.
    pub fn download_dump(&mut self) -> Result<Vec<u8>> {
        let response = self.query(&Command::DownloadDump)?;
        ensure_modem_ready(&response)?;
        xmodem::receive(self.transport_mut(), &XmodemConfig::default())
    }

    /// Upload a dump to the active slot via XMODEM.
    pub fn upload_dump(&mut self, data: &[u8]) -> Result<()> {
        // Match the Android client's sequence:
        // GDMMODE=0 -> PCRUPLOAD -> XMODEM send -> GDMMODE=0 -> STORE.
        self.execute(&Command::Raw("GDMMODE=0".into()))?;
        let response = self.query(&Command::UploadDump)?;
        ensure_modem_ready(&response)?;
        xmodem::send(self.transport_mut(), data, &XmodemConfig::default())?;
        self.execute(&Command::Raw("GDMMODE=0".into()))?;
        self.execute(&Command::Store)?;
        Ok(())
    }

    /// Download the device's Crypto1 detection log via XMODEM.
    pub fn download_detection(&mut self) -> Result<Vec<u8>> {
        let response = self.query(&Command::GetDetection)?;
        ensure_modem_ready(&response)?;
        xmodem::receive(self.transport_mut(), &XmodemConfig::default())
    }
}

fn ensure_modem_ready(response: &Response) -> Result<()> {
    if response.is_waiting_for_modem() || response.is_success() {
        Ok(())
    } else {
        response.ensure_success()
    }
}

fn parse_u8(data: &str, command: &str) -> Result<u8> {
    data.trim().parse::<u8>().map_err(|_| {
        Error::UnexpectedResponse(format!("{command} returned non-integer payload: {data:?}"))
    })
}

fn parse_u32(data: &str, command: &str) -> Result<u32> {
    data.trim().parse::<u32>().map_err(|_| {
        Error::UnexpectedResponse(format!("{command} returned non-integer payload: {data:?}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MockTransport;

    #[test]
    fn info_round_trip_over_mock_transport() {
        let mut transport =
            MockTransport::with_input(b"101:OK WITH TEXT\r\nChameleonMini RevGP\r\n".to_vec());
        transport.push_input(b"");
        let mut device = Device::new(transport);

        let info = device.info().unwrap();
        assert_eq!(info, "ChameleonMini RevGP");
        assert_eq!(device.transport().written(), b"PCRPANDA?\r\n");
    }

    #[test]
    fn parses_numeric_queries() {
        let transport = MockTransport::with_input(b"101:OK WITH TEXT\r\n9\r\n".to_vec());
        let mut device = Device::new(transport);
        assert_eq!(device.active_slot_setting().unwrap(), 9);
        assert_eq!(device.transport().written(), b"SETTING?\r\n");
    }

    #[test]
    fn identify_card_round_trip() {
        let transport = MockTransport::with_input(
            b"101:OK WITH TEXT\r\nATQA:\t0000\r\nUID:\t84932154\r\nSAK:\t00\r\n".to_vec(),
        );
        let mut device = Device::new(transport);
        let card = device.identify_card().unwrap();
        assert_eq!(card.atqa, "0000");
        assert_eq!(card.uid, "84932154");
        assert_eq!(card.sak, "00");
        assert_eq!(device.transport().written(), b"IDENTIFY\r\n");
    }

    #[test]
    fn surfaces_device_error_code() {
        let transport = MockTransport::with_input(b"200:UNKNOWN COMMAND\r\n".to_vec());
        let mut device = Device::new(transport);
        let err = device.info().unwrap_err();
        assert!(matches!(err, Error::Device { code: 200, .. }));
    }

    #[test]
    fn times_out_when_no_response() {
        let mut transport = MockTransport::new();
        transport.push_input(b"");
        let mut device = Device::with_timeouts(
            transport,
            DeviceTimeouts {
                response: Duration::from_millis(1),
                idle: Duration::from_millis(1),
            },
        );
        let err = device.info().unwrap_err();
        assert!(matches!(err, Error::Timeout));
    }
}
