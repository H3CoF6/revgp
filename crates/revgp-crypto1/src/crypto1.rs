//! Crypto1 stream cipher and PRNG primitives for MIFARE Classic.
//!
//! Bit-level implementation matches the reference crapto1 semantics used by
//! the PCR532 firmware/tools: state is stored as an interleaved pair of
//! (`odd`, `even`) 24-bit shift registers and the filter function uses the
//! standard 5 nibble lookup constants.

/// Feedback polynomial mask for the odd LFSR half.
pub const LF_POLY_ODD: u32 = 0x29CE5C;
/// Feedback polynomial mask for the even LFSR half.
pub const LF_POLY_EVEN: u32 = 0x870804;

/// The interleaved Crypto1 LFSR state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Crypto1State {
    pub odd: u32,
    pub even: u32,
}

impl Crypto1State {
    #[inline]
    pub const fn new(odd: u32, even: u32) -> Self {
        Self { odd, even }
    }

    /// Whether both shift registers are zero (empty slot / sentinel).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.odd == 0 && self.even == 0
    }
}

/// Crypto1 nonlinear filter function over the 20-bit state window.
#[inline]
pub const fn filter(x: u32) -> u8 {
    let mut f = (0xf22c0u32 >> (x & 0xf)) & 16;
    f |= (0x6c9c0u32 >> ((x >> 4) & 0xf)) & 8;
    f |= (0x3c8b0u32 >> ((x >> 8) & 0xf)) & 4;
    f |= (0x1e458u32 >> ((x >> 12) & 0xf)) & 2;
    f |= (0x0d938u32 >> ((x >> 16) & 0xf)) & 1;
    ((0xEC57E80Au32 >> f) & 1) as u8
}

/// Lookup table for [`filter`] over all 2^20 state windows, initialized once.
static FILTER_LUT: std::sync::LazyLock<Box<[u8; 1 << 20]>> = std::sync::LazyLock::new(|| {
    let mut lut = Box::new([0u8; 1 << 20]);
    for (i, slot) in lut.iter_mut().enumerate() {
        *slot = filter(i as u32);
    }
    lut
});

/// Table-backed filter lookup (same result as [`filter`], faster in hot loops).
#[inline(always)]
pub fn filter_fast(x: u32) -> u8 {
    FILTER_LUT[(x & 0xfffff) as usize]
}

/// Two-bit filter result for the even/odd pair `x` and `x | 1`.
///
/// Assumes `x` is even, matching the table indexing used by the reference
/// recovery routines (bit 0 selects the pairing).
#[inline(always)]
pub fn filter_pair(x: u32) -> u32 {
    let x = x & !1;
    (filter_fast(x) as u32) | ((filter_fast(x | 1) as u32) << 1)
}

/// 64-bit word with bit `j` set when `filter((w << 6) | j) == 1`.
#[inline]
pub fn filter_word(w: u32) -> u64 {
    let base = ((w & 0x3fff) << 6) as usize;
    let mut bits = 0u64;
    let mut j = 0usize;
    while j < 64 {
        bits |= (FILTER_LUT[base | j] as u64) << j;
        j += 1;
    }
    bits
}

/// Lazy 64-bit-per-word table for [`filter_word`], keyed by `w & 0x3fff`.
static FILTER_WORD_LUT: std::sync::LazyLock<Box<[u64; 1 << 14]>> = std::sync::LazyLock::new(|| {
    let mut lut = Box::new([0u64; 1 << 14]);
    for (w, slot) in lut.iter_mut().enumerate() {
        let base = w << 6;
        let mut bits = 0u64;
        for j in 0..64 {
            bits |= (FILTER_LUT[base | j] as u64) << j;
        }
        *slot = bits;
    }
    lut
});

/// Cached [`filter_word`] (the same value, precomputed for every 14-bit `w`).
#[inline(always)]
pub fn filter_word_cached(w: u32) -> u64 {
    FILTER_WORD_LUT[(w & 0x3fff) as usize]
}

/// Spread the bits of a 32-bit word so each becomes a 2-bit pair (`0` → `00`,
/// `1` → `11`), expanding 32 states to 64 child states.
#[inline]
pub fn spread2(x: u32) -> u64 {
    let mut v = x as u64;
    v = (v | (v << 16)) & 0x0000_FFFF_0000_FFFF;
    v = (v | (v << 8)) & 0x00FF_00FF_00FF_00FF;
    v = (v | (v << 4)) & 0x0F0F_0F0F_0F0F_0F0F;
    v = (v | (v << 2)) & 0x3333_3333_3333_3333;
    v = (v | (v << 1)) & 0x5555_5555_5555_5555;
    v | (v << 1)
}

/// Parity of all set bits in `x` (the reference `evenparity32`).
#[inline(always)]
pub fn even32(x: u32) -> u32 {
    x.count_ones() & 1
}

/// Odd parity of a byte (`oddparity8` in the reference tools).
#[inline(always)]
pub const fn oddparity8(x: u8) -> u8 {
    (x.count_ones() as u8 & 1) ^ 1
}

/// Even parity of a byte.
#[inline(always)]
pub const fn evenparity8(x: u8) -> u8 {
    x.count_ones() as u8 & 1
}

/// Distance (in PRNG clocks) from one weak tag nonce to another.
///
/// Port of crapto1 `nonce_distance`: valid for nonces produced by the
/// deterministic MIFARE Classic PRNG.
pub fn nonce_distance(from: u32, to: u32) -> i32 {
    static DIST: std::sync::LazyLock<Vec<u16>> = std::sync::LazyLock::new(|| {
        let mut dist = vec![0u16; 1 << 16];
        let mut x: u16 = 1;
        for i in 1..=u16::MAX {
            dist[(((x & 0xff) << 8) | (x >> 8)) as usize] = i;
            x = (x >> 1) | ((x ^ (x >> 2) ^ (x >> 3) ^ (x >> 5)) << 15);
        }
        dist
    });
    let to_idx = (to >> 16) as usize;
    let from_idx = (from >> 16) as usize;
    (65535 + DIST[to_idx] as i32 - DIST[from_idx] as i32) % 65535
}

/// Check whether a tag nonce is deterministic (weak PRNG / darkside-prone).
pub fn validate_prng_nonce(nonce: u32) -> bool {
    let mut x = (nonce >> 16) as u16;
    x = ((x & 0xff) << 8) | (x >> 8);
    for _ in 0..16 {
        x = (x >> 1) | ((x ^ (x >> 2) ^ (x >> 3) ^ (x >> 5)) << 15);
    }
    x = ((x & 0xff) << 8) | (x >> 8);
    x as u32 == (nonce & 0xffff)
}

/// Create a Crypto1 state initialized from a 48-bit key.
pub fn crypto1_create(key: u64) -> Crypto1State {
    let mut odd = 0u32;
    let mut even = 0u32;
    let mut i = 47i32;
    while i > 0 {
        odd = (odd << 1) | (((key >> (((i - 1) ^ 7) as u32)) & 1) as u32);
        even = (even << 1) | (((key >> ((i ^ 7) as u32)) & 1) as u32);
        i -= 2;
    }
    Crypto1State { odd, even }
}

/// Recover the 48-bit key register contents from an LFSR state.
pub fn crypto1_get_lfsr(s: &Crypto1State) -> u64 {
    let mut lfsr = 0u64;
    let mut i = 23i32;
    while i >= 0 {
        lfsr = (lfsr << 1) | (((s.odd >> ((i ^ 3) as u32)) & 1) as u64);
        lfsr = (lfsr << 1) | (((s.even >> ((i ^ 3) as u32)) & 1) as u64);
        i -= 1;
    }
    lfsr
}

/// Clock Crypto1 by one bit, returning the keystream bit.
#[inline]
pub fn crypto1_bit(s: &mut Crypto1State, in_bit: u8, is_encrypted: bool) -> u8 {
    let ret = filter_fast(s.odd);
    let mut feedin = (ret & (is_encrypted as u8)) as u32;
    feedin ^= (in_bit & 1) as u32;
    feedin ^= LF_POLY_ODD & s.odd;
    feedin ^= LF_POLY_EVEN & s.even;
    s.even = (s.even << 1) | even32(feedin);
    std::mem::swap(&mut s.odd, &mut s.even);
    ret
}

/// Clock Crypto1 by one byte (LSB first), returning the keystream byte.
pub fn crypto1_byte(s: &mut Crypto1State, in_byte: u8, is_encrypted: bool) -> u8 {
    let mut ret = 0u8;
    for i in 0..8 {
        ret |= crypto1_bit(s, (in_byte >> i) & 1, is_encrypted) << i;
    }
    ret
}

/// Clock Crypto1 by one 32-bit word, returning the keystream word.
pub fn crypto1_word(s: &mut Crypto1State, in_word: u32, is_encrypted: bool) -> u32 {
    let mut ret = 0u32;
    for i in 0..32u32 {
        let bit = ((in_word >> (i ^ 24)) & 1) as u8;
        ret |= (crypto1_bit(s, bit, is_encrypted) as u32) << (24 ^ i);
    }
    ret
}

/// LFSR rollback by one bit.
pub fn lfsr_rollback_bit(s: &mut Crypto1State, in_bit: u8, fb: bool) -> u8 {
    s.odd &= 0xffffff;
    core::mem::swap(&mut s.odd, &mut s.even);

    let mut out = s.even & 1;
    s.even >>= 1;
    out ^= LF_POLY_EVEN & s.even;
    out ^= LF_POLY_ODD & s.odd;
    out ^= (in_bit & 1) as u32;
    let ret = filter_fast(s.odd);
    out ^= (ret as u32) & (fb as u32);
    s.even |= even32(out) << 23;
    ret
}

/// LFSR rollback by one byte (MSB first, matching `lfsr_rollback_word`).
pub fn lfsr_rollback_byte(s: &mut Crypto1State, in_byte: u8, fb: bool) -> u8 {
    let mut ret = 0u8;
    for i in (0..8).rev() {
        ret |= lfsr_rollback_bit(s, (in_byte >> i) & 1, fb) << i;
    }
    ret
}

/// LFSR rollback by one 32-bit word.
pub fn lfsr_rollback_word(s: &mut Crypto1State, in_word: u32, fb: bool) -> u32 {
    let mut ret = 0u32;
    for i in (0..32).rev() {
        let bit = ((in_word >> (i ^ 24)) & 1) as u8;
        ret |= (lfsr_rollback_bit(s, bit, fb) as u32) << (i ^ 24);
    }
    ret
}

/// MIFARE Classic PRNG successor function (suc_nonce).
pub fn prng_successor(x: u32, n: u32) -> u32 {
    let mut x = x.swap_bytes();
    for _ in 0..n {
        let feedback = ((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) & 1;
        x = (x >> 1) | (feedback << 31);
    }
    x.swap_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_matches_reference_vectors() {
        // Reference values from the standard table construction.
        assert_eq!(filter(0), 0);
        assert_eq!(filter(1), 0);
        assert_eq!(filter(0xfffff), 1);
        assert_eq!(filter_fast(0x12345), filter(0x12345));
    }

    #[test]
    fn prng_successor_reference_vector() {
        assert_eq!(prng_successor(0xD6713998, 64), 0xF99BA7B2);
        assert_eq!(prng_successor(0xB21D7524, 64), 0xF21F0F43);
        assert_eq!(prng_successor(0x12345678, 0), 0x12345678);
    }

    #[test]
    fn create_and_get_lfsr_round_trip() {
        let key = 0xd3f7d3f7d3f7u64;
        let state = crypto1_create(key);
        assert_eq!(crypto1_get_lfsr(&state), key);
    }

    #[test]
    fn rollback_reverses_word_clocks() {
        let key = 0x112233445566u64;
        let mut s = crypto1_create(key);
        let before = s;
        let _ = crypto1_word(&mut s, 0xDEADBEEF, false);
        let _ = crypto1_word(&mut s, 0x55AA55AA, true);
        lfsr_rollback_word(&mut s, 0x55AA55AA, true);
        lfsr_rollback_word(&mut s, 0xDEADBEEF, false);
        assert_eq!(s, before);
    }

    #[test]
    fn word_keystream_matches_live_key() {
        // Verified against a live MIFARE Classic auth captured by the device.
        let key = 0xd3f7d3f7d3f7u64;
        let uid = 0x2B536563u32;
        let nt = 0xD6713998u32;
        let ar_enc = 0x6BBDB8FAu32;
        let mut s = crypto1_create(key);
        crypto1_word(&mut s, uid ^ nt, false);
        crypto1_word(&mut s, 0xC3F514D6, true);
        let ks = crypto1_word(&mut s, 0, false);
        assert_eq!(ks, ar_enc ^ prng_successor(nt, 64));
    }

    #[test]
    fn weak_prng_validation() {
        // Construct a deterministic nonce by running the 16-step high-word
        // transform and checking validate_prng_nonce accepts it.
        let high: u16 = 0x1234;
        let mut x = ((high & 0xff) << 8) | (high >> 8);
        for _ in 0..16 {
            x = (x >> 1) | ((x ^ (x >> 2) ^ (x >> 3) ^ (x >> 5)) << 15);
        }
        let low = ((x & 0xff) << 8) | (x >> 8);
        let nonce = ((high as u32) << 16) | low as u32;
        assert!(validate_prng_nonce(nonce));
        // Consecutive weak nonces produced by prng_successor are reachable.
        let next = prng_successor(nonce, 1);
        assert!(validate_prng_nonce(next));
        let d = nonce_distance(nonce, next);
        assert!(d == 1 || d == 65534 || d == 0, "d={d}");
    }
}
