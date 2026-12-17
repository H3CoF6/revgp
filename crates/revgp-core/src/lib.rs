//! Core protocol, device abstractions, and detection data types for RevGP
//! devices (ChameleonMini RevGP / PCR Panda V2.0 / pcr532).

pub mod detection;
pub mod device;
pub mod error;
pub mod protocol;
pub mod transport;

pub use detection::{DetectionPacket, DetectionUnit};
pub use device::{Slot, SlotGroup};
pub use error::{Error, Result};
pub use protocol::{Command, Response};
pub use transport::{MockTransport, Transport};
