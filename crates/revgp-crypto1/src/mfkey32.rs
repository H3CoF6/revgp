//! MIFARE Classic key recovery from reader nonce samples (mfkey32v2).
//!
//! The actual attack implementation will land here once captured detection
//! data from the device has been validated.

/// One 32-bit nonce sample captured by the device during reader authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NonceSample {
    /// Card UID.
    pub uid: u32,
    /// First nonce (Nt).
    pub nt: u32,
    /// Reader challenge (Nr).
    pub nr: u32,
    /// Reader response (Ar).
    pub ar: u32,
}
