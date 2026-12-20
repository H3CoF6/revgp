//! Crypto1 cryptanalysis primitives for MIFARE Classic.
//!
//! This crate stays independent of transports and device I/O so recovery
//! attacks can be tested against captured vectors and reused by both the CLI
//! and a future desktop GUI.

pub mod combrute;
pub mod crypto1;
pub mod darkside;
pub mod hardnested;
pub mod key;
pub mod lfsr;
pub mod mfkey;
pub mod mfkey32;

pub use key::Crypto1Key;
pub use mfkey32::NonceSample;
