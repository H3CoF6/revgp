//! XMODEM (128-byte checksum variant) used by RevGP dump/detection transfers.
//!
//! The Android client uses the classic 128-byte XMODEM checksum protocol
//! (SOH + block + ~block + 128 bytes + 1-byte sum), with NAK as the receiver
//! start request and EOT terminated by ACK.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::transport::Transport;

pub const SOH: u8 = 0x01;
pub const EOT: u8 = 0x04;
pub const ACK: u8 = 0x06;
pub const NAK: u8 = 0x15;
pub const CAN: u8 = 0x18;
pub const BLOCK_SIZE: usize = 128;

/// XMODEM timing and retry settings.
#[derive(Debug, Clone, Copy)]
pub struct XmodemConfig {
    /// Maximum time to wait for the next byte from the device.
    pub block_timeout: Duration,
    /// Maximum consecutive retries/errors before aborting the transfer.
    pub max_retries: usize,
}

impl Default for XmodemConfig {
    fn default() -> Self {
        Self {
            block_timeout: Duration::from_secs(3),
            max_retries: 10,
        }
    }
}

/// Receive a file from the device after it has been put into XMODEM mode.
pub fn receive<T: Transport>(transport: &mut T, config: &XmodemConfig) -> Result<Vec<u8>> {
    let mut reader = ByteReader::new(transport, config.block_timeout);
    let mut output = Vec::new();
    let mut expected_block: u8 = 1;
    let mut errors = 0usize;

    write_byte(reader.transport, NAK)?;

    loop {
        match reader.read_byte() {
            Ok(EOT) => {
                write_byte(reader.transport, ACK)?;
                return Ok(output);
            }
            Ok(SOH) => {
                let mut frame = [0u8; 131];
                if let Err(err) = reader.read_exact(&mut frame) {
                    if matches!(err, Error::Timeout) {
                        errors += 1;
                        if errors > config.max_retries {
                            abort_transfer(reader.transport);
                            return Err(err);
                        }
                        write_byte(reader.transport, NAK)?;
                        continue;
                    }
                    return Err(err);
                }

                let block = frame[0];
                let block_inv = frame[1];
                let data = &frame[2..130];
                let expected_checksum = frame[130];

                if block_inv != !block || expected_checksum != checksum(data) {
                    errors += 1;
                    if errors > config.max_retries {
                        abort_transfer(reader.transport);
                        return Err(Error::Protocol("too many bad XMODEM blocks".into()));
                    }
                    write_byte(reader.transport, NAK)?;
                    continue;
                }

                if block == expected_block {
                    output.extend_from_slice(data);
                    expected_block = expected_block.wrapping_add(1);
                    errors = 0;
                    write_byte(reader.transport, ACK)?;
                } else if block == expected_block.wrapping_sub(1) {
                    // Duplicate block caused by a lost ACK: acknowledge and ignore.
                    errors = 0;
                    write_byte(reader.transport, ACK)?;
                } else {
                    errors += 1;
                    if errors > config.max_retries {
                        abort_transfer(reader.transport);
                        return Err(Error::Protocol(format!(
                            "unexpected XMODEM block {block}, expected {expected_block}"
                        )));
                    }
                    write_byte(reader.transport, NAK)?;
                }
            }
            Ok(CAN) => {
                return Err(Error::Protocol("device cancelled XMODEM transfer".into()));
            }
            Ok(_) => {
                errors += 1;
                if errors > config.max_retries {
                    abort_transfer(reader.transport);
                    return Err(Error::Protocol("unexpected XMODEM framing byte".into()));
                }
                write_byte(reader.transport, NAK)?;
            }
            Err(err) => {
                if matches!(err, Error::Timeout) {
                    errors += 1;
                    if errors > config.max_retries {
                        abort_transfer(reader.transport);
                        return Err(err);
                    }
                    write_byte(reader.transport, NAK)?;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

/// Send a file to the device after it has been put into XMODEM receive mode.
pub fn send<T: Transport>(transport: &mut T, data: &[u8], config: &XmodemConfig) -> Result<()> {
    let mut reader = ByteReader::new(transport, config.block_timeout);
    let mut block_number: u8 = 1;

    for chunk in data.chunks(BLOCK_SIZE) {
        let mut payload = [0xFFu8; BLOCK_SIZE];
        payload[..chunk.len()].copy_from_slice(chunk);

        let mut frame = [0u8; 132];
        frame[0] = SOH;
        frame[1] = block_number;
        frame[2] = !block_number;
        frame[3..131].copy_from_slice(&payload);
        frame[131] = checksum(&payload);

        if !send_with_ack(&mut reader, &frame, config, "block")? {
            abort_transfer(reader.transport);
            return Err(Error::Protocol("XMODEM block was not acknowledged".into()));
        }
        block_number = block_number.wrapping_add(1);
    }

    let mut eot_acked = false;
    for _ in 0..=config.max_retries {
        write_byte(reader.transport, EOT)?;
        match reader.read_byte() {
            Ok(ACK) => {
                eot_acked = true;
                break;
            }
            Ok(NAK) => continue,
            Ok(CAN) => {
                return Err(Error::Protocol("device cancelled XMODEM upload".into()));
            }
            Ok(_) | Err(Error::Timeout) => continue,
            Err(err) => return Err(err),
        }
    }
    if !eot_acked {
        abort_transfer(reader.transport);
        return Err(Error::Protocol(
            "XMODEM end-of-transmission was not acknowledged".into(),
        ));
    }
    Ok(())
}

fn send_with_ack<T: Transport>(
    reader: &mut ByteReader<'_, T>,
    frame: &[u8],
    config: &XmodemConfig,
    what: &str,
) -> Result<bool> {
    for _ in 0..=config.max_retries {
        reader.transport.write_all(frame)?;
        reader.transport.flush()?;
        match reader.read_byte() {
            Ok(ACK) => return Ok(true),
            Ok(NAK) => continue,
            Ok(CAN) => {
                return Err(Error::Protocol(format!(
                    "device cancelled XMODEM upload during {what}"
                )));
            }
            Ok(_) => continue,
            Err(Error::Timeout) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(false)
}

fn checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |acc, byte| acc.wrapping_add(*byte))
}

fn write_byte<T: Transport>(transport: &mut T, byte: u8) -> Result<()> {
    transport.write_all(&[byte])?;
    transport.flush()
}

fn abort_transfer<T: Transport>(transport: &mut T) {
    let _ = transport.write_all(&[CAN, CAN]);
    let _ = transport.flush();
}

struct ByteReader<'a, T: Transport> {
    transport: &'a mut T,
    buffered: VecDeque<u8>,
    timeout: Duration,
}

impl<'a, T: Transport> ByteReader<'a, T> {
    fn new(transport: &'a mut T, timeout: Duration) -> Self {
        Self {
            transport,
            buffered: VecDeque::new(),
            timeout,
        }
    }

    fn read_byte(&mut self) -> Result<u8> {
        if let Some(byte) = self.buffered.pop_front() {
            return Ok(byte);
        }

        let deadline = Instant::now() + self.timeout;
        let mut buf = [0u8; 512];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let count = self.transport.read(&mut buf, remaining)?;
            if count == 0 {
                return Err(Error::Timeout);
            }
            self.buffered.extend(&buf[..count]);
            if let Some(byte) = self.buffered.pop_front() {
                return Ok(byte);
            }
        }
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        for slot in out {
            *slot = self.read_byte()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MockTransport;

    #[test]
    fn receives_blocks_and_eot() {
        let payload = [0x5Au8; BLOCK_SIZE];
        let mut wire = vec![SOH, 1, 0xFE];
        wire.extend_from_slice(&payload);
        wire.push(checksum(&payload));
        wire.push(EOT);

        let mut transport = MockTransport::with_input(wire);
        let received = receive(&mut transport, &XmodemConfig::default()).unwrap();

        assert_eq!(received, payload);
        assert_eq!(transport.written(), &[NAK, ACK, ACK]);
    }

    #[test]
    fn rejects_bad_checksum_then_accepts_retry() {
        let payload = [0x11u8; BLOCK_SIZE];
        let mut wire = vec![SOH, 1, 0xFE];
        wire.extend_from_slice(&payload);
        wire.push(checksum(&payload).wrapping_add(1));
        wire.extend_from_slice(&[SOH, 1, 0xFE]);
        wire.extend_from_slice(&payload);
        wire.push(checksum(&payload));
        wire.push(EOT);

        let mut transport = MockTransport::with_input(wire);
        let received = receive(&mut transport, &XmodemConfig::default()).unwrap();

        assert_eq!(received, payload);
        assert_eq!(transport.written(), &[NAK, NAK, ACK, ACK]);
    }

    #[test]
    fn sends_blocks_with_padding_and_eot() {
        let data = vec![0x22u8; 130];
        let transport = MockTransport::with_input(vec![ACK, ACK, ACK]);
        let mut transport = transport;
        send(&mut transport, &data, &XmodemConfig::default()).unwrap();

        let written = transport.written();
        assert_eq!(written.len(), 132 * 2 + 1);
        assert_eq!(written[0], SOH);
        assert_eq!(written[1], 1);
        assert_eq!(written[2], 0xFE);
        assert_eq!(written[132], SOH);
        assert_eq!(written[133], 2);
        assert_eq!(written[134], 0xFD);
        assert_eq!(written[132 + 3 + 127], 0xFF);
        assert_eq!(written[132 + 131], 0xC6);
        assert_eq!(*written.last().unwrap(), EOT);
    }

    #[test]
    fn times_out_and_aborts_when_device_silent() {
        let mut transport = MockTransport::new();
        let config = XmodemConfig {
            block_timeout: Duration::from_millis(1),
            max_retries: 1,
        };
        let err = receive(&mut transport, &config).unwrap_err();
        assert!(matches!(err, Error::Timeout));
        assert!(transport.written().ends_with(&[CAN, CAN]));
    }
}
