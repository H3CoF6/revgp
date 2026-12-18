//! Ciphertext-only "hardnested" attack (Meijer/Verdult 2015) for hardened
//! MIFARE Classic cards.
//!
//! Rust port of the Proxmark3 hardnested implementation (`cmdhfmfhard.c`,
//! `client/deps/hardnested/*`) operating on captured encrypted nonces. The
//! solver is purely offline: given a known sector key's authentication nonces
//! (or a PM3 `nonces.bin` file) it recovers the target 48-bit Crypto1 key.
//! Collection against a physical card is handled by the transport/device
//! layer.

pub mod bitarray;
pub mod brute;
pub mod solver;
pub mod tables;

pub use solver::{
    HardnestedError, HardnestedNonce, read_nonce_file, recover_from_file, recover_from_nonces,
};

use std::sync::Arc;

use bitarray::BitArray;

pub const NUM_SUMS: usize = 19;
pub const NUM_PART_SUMS: usize = 9;
pub const SUMS: [u16; NUM_SUMS] = [
    0, 32, 56, 64, 80, 96, 104, 112, 120, 128, 136, 144, 152, 160, 176, 192, 200, 224, 256,
];
pub const EVEN: usize = 0;
pub const ODD: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceEntry {
    pub nonce_enc: u32,
    pub par_enc: u8, // low 4 bits: parity of the 4 nonce bytes (MSB byte = bit 3)
}

#[derive(Clone, Copy, Debug)]
pub struct GuessSumA8 {
    pub prob: f32,
    pub num_states: u64,
    pub sum_a8_idx: u16,
}

impl Default for GuessSumA8 {
    fn default() -> Self {
        Self {
            prob: 0.0,
            num_states: 0,
            sum_a8_idx: 0,
        }
    }
}

pub struct NonceBucket {
    pub entries: Vec<NonceEntry>,
    pub num: u16,
    pub sum: u16,
    pub sum_a8_guess: [GuessSumA8; NUM_SUMS],
    pub sum_a8_guess_dirty: bool,
    pub expected_num_brute_force: f32,
    pub bitflips: Vec<u8>,
    pub states_bitarray: [BitArray; 2],
    pub num_states_bitarray: [u32; 2],
    pub all_bitflips_dirty: [bool; 2],
}

impl NonceBucket {
    pub fn new() -> Self {
        let guess = std::array::from_fn(|j| GuessSumA8 {
            prob: 0.0,
            num_states: 0,
            sum_a8_idx: j as u16,
        });
        Self {
            entries: Vec::new(),
            num: 0,
            sum: 0,
            sum_a8_guess: guess,
            sum_a8_guess_dirty: false,
            expected_num_brute_force: 0.0,
            bitflips: vec![0u8; 0x400],
            states_bitarray: [BitArray::new_set(), BitArray::new_set()],
            num_states_bitarray: [1 << 24, 1 << 24],
            all_bitflips_dirty: [false, false],
        }
    }

    #[inline]
    pub fn search_2nd_byte(&self, b2: u8) -> Option<NonceEntry> {
        let target = (b2 as u32) << 16;
        let idx = self
            .entries
            .partition_point(|e| (e.nonce_enc & 0x00ff_0000) < target);
        self.entries
            .get(idx)
            .filter(|e| (e.nonce_enc & 0x00ff_0000) == target)
            .copied()
    }
}

#[derive(Clone, Debug)]
pub struct StateList {
    pub odd: Arc<Vec<u32>>,
    pub even: Arc<Vec<u32>>,
}

impl StateList {
    pub fn new(odd: Vec<u32>, even: Vec<u32>) -> Self {
        Self {
            odd: Arc::new(odd),
            even: Arc::new(even),
        }
    }
}
