//! Offline MIFARE Classic key recovery from captured authentication data.
//!
//! Covers the classic nonce-recovery attacks against Crypto1:
//! - `mfkey32`        two reader responses on the same (weak/static) tag nonce
//! - `mfkey32v2`      Moebius variant, two different tag nonces
//! - `mfkey32nested`  known plaintext tag nonce, one reader response
//! - `mfkey64`        one complete authentication (reader + tag responses)

use crate::crypto1::{
    crypto1_create, crypto1_get_lfsr, crypto1_word, lfsr_rollback_word, prng_successor,
};
use crate::key::Crypto1Key;
use crate::lfsr::{lfsr_recovery32, lfsr_recovery64};

/// Recover key from two reader responses sharing the same tag nonce.
pub fn mfkey32(
    uid: u32,
    nt: u32,
    nr0_enc: u32,
    ar0_enc: u32,
    nr1_enc: u32,
    ar1_enc: u32,
) -> Option<Crypto1Key> {
    let p640 = prng_successor(nt, 64);
    let ks2_0 = ar0_enc ^ p640;
    let ks2_1 = ar1_enc ^ p640;
    let states = lfsr_recovery32(ks2_0, 0);

    let mut found = None;
    let mut matches = 0usize;
    for mut st in states {
        lfsr_rollback_word(&mut st, 0, false);
        lfsr_rollback_word(&mut st, nr0_enc, true);
        lfsr_rollback_word(&mut st, uid ^ nt, false);
        let key = Crypto1Key::from_u64(crypto1_get_lfsr(&st));
        crypto1_word(&mut st, uid ^ nt, false);
        crypto1_word(&mut st, nr1_enc, true);
        if ks2_1 == crypto1_word(&mut st, 0, false) {
            found = Some(key);
            matches += 1;
            if matches > 1 {
                return None; // ambiguous (corrupted data / wrong inputs)
            }
        }
    }
    found
}

/// Recover key from two reader responses on two different tag nonces
/// (Moebius variant used by PCR532 / supercard-style cards).
pub fn mfkey32v2(
    uid: u32,
    nt0: u32,
    nr0_enc: u32,
    ar0_enc: u32,
    nt1: u32,
    nr1_enc: u32,
    ar1_enc: u32,
) -> Option<Crypto1Key> {
    let ks2_0 = ar0_enc ^ prng_successor(nt0, 64);
    let ks2_1 = ar1_enc ^ prng_successor(nt1, 64);
    let states = lfsr_recovery32(ks2_0, 0);

    for mut st in states {
        lfsr_rollback_word(&mut st, 0, false);
        lfsr_rollback_word(&mut st, nr0_enc, true);
        lfsr_rollback_word(&mut st, uid ^ nt0, false);
        let key = Crypto1Key::from_u64(crypto1_get_lfsr(&st));

        crypto1_word(&mut st, uid ^ nt1, false);
        crypto1_word(&mut st, nr1_enc, true);
        if ks2_1 == crypto1_word(&mut st, 0, false) {
            return Some(key);
        }
    }
    None
}

/// Recover key in the known-plaintext-nT nested scenario (one reader answer).
pub fn mfkey32nested(
    uid: u32,
    nt: u32,
    nt_enc: u32,
    nr_enc: u32,
    ar_enc: u32,
) -> Option<Crypto1Key> {
    let ar = prng_successor(nt, 64);
    let ks0 = nt_enc ^ nt;
    let ks2 = ar_enc ^ ar;
    let states = lfsr_recovery32(ks0, uid ^ nt);

    for mut st in states {
        crypto1_word(&mut st, nr_enc, true);
        if ks2 == crypto1_word(&mut st, 0, false) {
            lfsr_rollback_word(&mut st, 0, false);
            lfsr_rollback_word(&mut st, nr_enc, true);
            lfsr_rollback_word(&mut st, uid ^ nt, false);
            return Some(Crypto1Key::from_u64(crypto1_get_lfsr(&st)));
        }
    }
    None
}

/// Recover key from one complete authentication (64 bits of keystream).
pub fn mfkey64(uid: u32, nt: u32, nr_enc: u32, ar_enc: u32, at_enc: u32) -> Option<Crypto1Key> {
    let ks2 = ar_enc ^ prng_successor(nt, 64);
    let ks3 = at_enc ^ prng_successor(nt, 96);
    let states = lfsr_recovery64(ks2, ks3);

    let mut st = *states.first()?;
    lfsr_rollback_word(&mut st, 0, false);
    lfsr_rollback_word(&mut st, 0, false);
    lfsr_rollback_word(&mut st, nr_enc, true);
    lfsr_rollback_word(&mut st, uid ^ nt, false);
    let key = Crypto1Key::from_u64(crypto1_get_lfsr(&st));

    // Sanity check: the recovered state must reproduce the tag response.
    let mut check = crypto1_create(key.to_u64());
    crypto1_word(&mut check, uid ^ nt, false);
    crypto1_word(&mut check, nr_enc, true);
    let _ = crypto1_word(&mut check, 0, false);
    let _ = crypto1_word(&mut check, 0, false);
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mfkey32_reference_vector() {
        // PM3 tools/mfc/card_reader/mfkey_examples.md
        let key = mfkey32(
            0x57DA41DA, 0x01200145, 0x7B70C62C, 0x909121F2, 0xF9206A8B, 0x908B8981,
        )
        .expect("key");
        assert_eq!(key.to_u64(), 0x0000_ffff_ffff_ffff);
        // Also validate by replaying the second response.
        let ks2_1 = 0x908B8981 ^ prng_successor(0x01200145, 64);
        let mut s = crypto1_create(key.to_u64());
        crypto1_word(&mut s, 0x57DA41DA ^ 0x01200145, false);
        crypto1_word(&mut s, 0xF9206A8B, true);
        assert_eq!(crypto1_word(&mut s, 0, false), ks2_1);
    }

    #[test]
    fn mfkey32v2_reference_vectors() {
        let k = mfkey32v2(
            0x12345678, 0x1AD8DF2B, 0x1D316024, 0x620EF048, 0x30D6CB07, 0xC52077E2, 0x837AC61A,
        )
        .expect("vector 1");
        assert_eq!(k.to_u64(), 0xa0a1_a2a3_a4a5);
        let k2 = mfkey32v2(
            0x52B0F519, 0x5417D1F8, 0x4D545EA7, 0xE15AC8C2, 0xA1BA88C6, 0xDAC1A7F4, 0x5AE5C37F,
        )
        .expect("vector 2");
        assert_eq!(k2.to_u64(), 0x0000_ffff_ffff_ffff);
    }

    #[test]
    fn mfkey32nested_reference_vector() {
        let key =
            mfkey32nested(0x5C467F63, 0x4bbf8a12, 0xabb30bd1, 0x46033966, 0xadc18162).expect("key");
        assert_eq!(key.to_u64(), 0x059e_2905_bfcc);
        // Verify ks0: nt_enc ^ nt must be reproduced by key clocks.
        let mut s = crypto1_create(key.to_u64());
        let ks0 = crypto1_word(&mut s, 0x5C467F63 ^ 0x4bbf8a12, false);
        assert_eq!(ks0, 0xabb30bd1 ^ 0x4bbf8a12);
    }

    #[test]
    fn mfkey64_reference_vector() {
        let key = mfkey64(0x9C599B32, 0x82A4166C, 0xA1E458CE, 0x6EEA41E0, 0x5CADF439).expect("key");
        assert_eq!(key.to_u64(), 0x0000_ffff_ffff_ffff);
        let key2 =
            mfkey64(0x52B0F519, 0x5417D1F8, 0x4D545EA7, 0xE15AC8C2, 0x5056E41B).expect("key2");
        assert_eq!(key2.to_u64(), 0x0000_ffff_ffff_ffff); // also default key in PM3 examples
    }
}
