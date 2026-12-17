use std::fmt;

/// A 48-bit MIFARE Classic Crypto1 key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Crypto1Key(pub [u8; 6]);

impl Crypto1Key {
    /// Construct a key from six raw bytes.
    pub const fn from_bytes(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Return the key bytes.
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }
}

impl fmt::Debug for Crypto1Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Crypto1Key({self})")
    }
}

impl fmt::Display for Crypto1Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}
