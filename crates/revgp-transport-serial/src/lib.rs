//! USB serial / UART transport for RevGP devices.

use std::io::{ErrorKind, Read, Write};
use std::time::Duration;

use revgp_core::{Error, Result, Transport};
use serialport::{DataBits, FlowControl, Parity, SerialPort, StopBits};

/// Serial connection settings.
#[derive(Debug, Clone, Copy)]
pub struct SerialConfig {
    /// Baud rate used by the RevGP UART bridge.
    pub baud_rate: u32,
    /// Default timeout used when opening the port.
    pub timeout: Duration,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            baud_rate: 115_200,
            timeout: Duration::from_millis(500),
        }
    }
}

/// A [`Transport`] backed by a serial port (USB-UART, COM port, etc.).
pub struct SerialTransport {
    port: Box<dyn SerialPort>,
    connected: bool,
}

impl SerialTransport {
    /// Open a serial port with 8N1 settings and no flow control.
    pub fn open(path: &str, config: SerialConfig) -> Result<Self> {
        let port = serialport::new(path, config.baud_rate)
            .data_bits(DataBits::Eight)
            .parity(Parity::None)
            .stop_bits(StopBits::One)
            .flow_control(FlowControl::None)
            .timeout(config.timeout)
            .open()
            .map_err(|err| Error::Transport(format!("failed to open serial port {path}: {err}")))?;

        Ok(Self {
            port,
            connected: true,
        })
    }
}

impl Transport for SerialTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        match self.port.write_all(data) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.connected = false;
                Err(Error::Io(err))
            }
        }
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        if buf.is_empty() || timeout.is_zero() {
            return Ok(0);
        }

        self.port
            .set_timeout(timeout)
            .map_err(|err| Error::Transport(format!("failed to set serial timeout: {err}")))?;

        match self.port.read(buf) {
            Ok(count) => Ok(count),
            Err(err) if err.kind() == ErrorKind::TimedOut => Ok(0),
            Err(err) if err.kind() == ErrorKind::Interrupted => Ok(0),
            Err(err) => {
                self.connected = false;
                Err(Error::Io(err))
            }
        }
    }

    fn flush(&mut self) -> Result<()> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        self.port.flush().map_err(Error::Io)
    }

    fn is_connected(&self) -> bool {
        self.connected
    }
}
