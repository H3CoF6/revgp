use std::fmt;

/// A 48-bit MIFARE Classic Crypto1 key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Crypto1Key(pub [u8; 6]);

impl Crypto1Key {
    /// Construct a key from six raw bytes (most significant byte first, as
    /// printed by the device/APK tools, e.g. `D3F7D3F7D3F7`).
    pub const fn from_bytes(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Construct a key from a 48-bit integer (the low 48 bits are used).
    pub const fn from_u64(value: u64) -> Self {
        Self([
            ((value >> 40) & 0xff) as u8,
            ((value >> 32) & 0xff) as u8,
            ((value >> 24) & 0xff) as u8,
            ((value >> 16) & 0xff) as u8,
            ((value >> 8) & 0xff) as u8,
            (value & 0xff) as u8,
        ])
    }

    /// Return the key as a 48-bit integer (big-endian byte order).
    pub const fn to_u64(self) -> u64 {
        ((self.0[0] as u64) << 40)
            | ((self.0[1] as u64) << 32)
            | ((self.0[2] as u64) << 24)
            | ((self.0[3] as u64) << 16)
            | ((self.0[4] as u64) << 8)
            | (self.0[5] as u64)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u64_round_trip() {
        let key = Crypto1Key::from_u64(0xd3f7d3f7d3f7);
        assert_eq!(key.to_string(), "D3F7D3F7D3F7");
        assert_eq!(key.to_u64(), 0xd3f7d3f7d3f7);
    }
}
