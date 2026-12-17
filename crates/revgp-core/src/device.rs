use std::fmt;

/// A card slot on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Slot(pub u8);

impl Slot {
    /// Create a slot address.
    pub const fn new(index: u8) -> Self {
        Self(index)
    }

    /// Return the raw slot number.
    pub const fn index(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A slot group on the device (1 or 2 on RevGP hardware).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SlotGroup(pub u8);

impl SlotGroup {
    /// Create a slot group address.
    pub const fn new(index: u8) -> Self {
        Self(index)
    }

    /// Return the raw slot group number.
    pub const fn index(self) -> u8 {
        self.0
    }
}

impl fmt::Display for SlotGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
