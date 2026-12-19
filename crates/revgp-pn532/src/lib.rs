//! PN532 UART protocol support for RevGP `PN532_ONLINE_READER` mode.
//!
//! In slot 9 (`CONFIG? == PN532_ONLINE_READER`) the device exposes a PN532
//! compatible UART command interface. This crate implements the framing,
//! register access, normal/bit-level `InCommunicateThru` transceives, and the
//! MIFARE Classic auth / nested-nonce collection routines used by the CLI.

pub mod mifare;
pub mod pn532;

pub use mifare::{HardnestedCapture, KeyType, Target};
pub use pn532::{BitResponse, Pdu, Pn532};
