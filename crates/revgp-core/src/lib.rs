//! Core protocol, device abstractions, and detection data types for RevGP
//! devices (ChameleonMini RevGP / PCR Panda V2.0 / pcr532).
//!
//! The crate is deliberately transport-agnostic: serial, Bluetooth RFCOMM,
//! BLE GATT, and mock transports all sit behind [`Transport`].

pub mod card;
pub mod detection;
pub mod device;
pub mod error;
pub mod protocol;
pub mod session;
pub mod transport;
pub mod xmodem;

pub use card::CardInfo;
pub use detection::{DetectionPacket, DetectionUnit};
pub use device::{Slot, SlotGroup};
pub use error::{Error, Result};
pub use protocol::{Command, Response};
pub use session::{Device, DeviceTimeouts};
pub use transport::{MockTransport, Transport};
