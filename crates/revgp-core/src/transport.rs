use std::collections::VecDeque;

use crate::error::Result;

/// Byte-oriented connection to a RevGP device.
///
/// Implementations will cover serial ports, classic Bluetooth RFCOMM/SPP,
/// and BLE GATT transparent-UART bridges.
pub trait Transport: Send {
    /// Write all bytes to the transport.
    fn write_all(&mut self, data: &[u8]) -> Result<()>;

    /// Read up to `buf.len()` bytes, returning `Ok(0)` if no data is available.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;

    /// Flush pending writes.
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    /// Whether the transport is currently connected.
    fn is_connected(&self) -> bool {
        true
    }

    /// Write a protocol line terminated with CRLF.
    fn write_line(&mut self, line: &str) -> Result<()> {
        let mut bytes = Vec::with_capacity(line.len() + 2);
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        self.write_all(&bytes)?;
        self.flush()
    }
}

/// In-memory transport useful for tests and protocol development.
#[derive(Debug, Default)]
pub struct MockTransport {
    rx: VecDeque<u8>,
    tx: Vec<u8>,
}

impl MockTransport {
    /// Create an empty mock transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a mock transport preloaded with bytes the host will read.
    pub fn with_input(data: impl Into<Vec<u8>>) -> Self {
        Self {
            rx: data.into().into(),
            tx: Vec::new(),
        }
    }

    /// Append bytes that will be returned by subsequent reads.
    pub fn push_input(&mut self, data: impl AsRef<[u8]>) {
        self.rx.extend(data.as_ref());
    }

    /// Bytes written by the host so far.
    pub fn written(&self) -> &[u8] {
        &self.tx
    }

    /// Take and clear the bytes written by the host.
    pub fn take_written(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx)
    }
}

impl Transport for MockTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.tx.extend_from_slice(data);
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let count = buf.len().min(self.rx.len());
        for slot in buf.iter_mut().take(count) {
            if let Some(byte) = self.rx.pop_front() {
                *slot = byte;
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_transport_round_trip() {
        let mut transport = MockTransport::with_input(b"OK\r\n".to_vec());
        transport.write_line("PCRPANDA?").unwrap();
        assert_eq!(transport.written(), b"PCRPANDA?\r\n");

        let mut buf = [0u8; 8];
        let n = transport.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK\r\n");
        assert_eq!(transport.read(&mut buf).unwrap(), 0);
    }
}
