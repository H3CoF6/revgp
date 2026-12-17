//! MIFARE Classic key recovery from reader nonce samples (mfkey32v2).
//!
//! The algorithm is the Moebius variant used by the PCR532 firmware: given
//! captured authentications `(nt, {nr}, {ar})` for the same UID and key,
//! recover the 48-bit Crypto1 key. It works for both identical and different
//! tag nonces, so it generalizes the classic mfkey32 case.
//!
//! Recovery is CPU heavy: one `lfsr_recovery32` pass produces tens of
//! thousands of candidate LFSR states. Candidate verification and group
//! recovery are parallelized with `rayon`.

use rayon::prelude::*;

use crate::crypto1::{
    crypto1_create, crypto1_get_lfsr, crypto1_word, lfsr_rollback_word, prng_successor,
};
use crate::key::Crypto1Key;
use crate::lfsr::lfsr_recovery32;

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

impl NonceSample {
    /// Construct a sample from the decoded fields.
    pub const fn new(uid: u32, nt: u32, nr: u32, ar: u32) -> Self {
        Self { uid, nt, nr, ar }
    }
}

/// Outcome of recovering a key for a group of samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupRecovery {
    /// Recovered 48-bit key.
    pub key: Crypto1Key,
    /// Number of samples in the group consistent with the recovered key.
    pub matched: usize,
    /// Total number of samples in the group.
    pub total: usize,
}

/// Check whether `key` reproduces the reader keystream for a single sample.
pub fn verify_key(key: Crypto1Key, sample: &NonceSample) -> bool {
    let mut s = crypto1_create(key.to_u64());
    crypto1_word(&mut s, sample.uid ^ sample.nt, false);
    crypto1_word(&mut s, sample.nr, true);
    let ks = crypto1_word(&mut s, 0, false);
    ks == sample.ar ^ prng_successor(sample.nt, 64)
}

/// Recover the key from two nonce samples captured for the same UID/key.
///
/// Returns `None` when the samples are inconsistent (corrupted record or
/// different keys).
pub fn mfkey32v2(a: &NonceSample, b: &NonceSample) -> Option<Crypto1Key> {
    if a.uid != b.uid {
        return None;
    }
    let ks2_a = a.ar ^ prng_successor(a.nt, 64);

    let states = lfsr_recovery32(ks2_a, 0);
    let uid = a.uid;
    let nt_a = a.nt;
    let nr_a = a.nr;

    let key = states.into_par_iter().find_map_any(|mut st| {
        lfsr_rollback_word(&mut st, 0, false);
        lfsr_rollback_word(&mut st, nr_a, true);
        lfsr_rollback_word(&mut st, uid ^ nt_a, false);
        let key = Crypto1Key::from_u64(crypto1_get_lfsr(&st));
        verify_key(key, b).then_some(key)
    })?;

    Some(key)
}

/// Recover a single key shared by a group of samples, verifying against the
/// whole group.
///
/// Runs `lfsr_recovery32` once for the reference sample, then checks all
/// candidate states in parallel. A candidate is accepted when it reproduces at
/// least one other sample in the group, which rejects false positives that
/// happen to match only the reference. If the reference sample is corrupted
/// the next sample is tried as reference.
pub fn recover_key_for_group(samples: &[NonceSample]) -> Option<GroupRecovery> {
    if samples.len() < 2 {
        return None;
    }
    let uid = samples[0].uid;

    for ref_idx in 0..samples.len() {
        let reference = samples[ref_idx];
        if reference.uid != uid {
            continue;
        }
        let ks2_a = reference.ar ^ prng_successor(reference.nt, 64);
        let states = lfsr_recovery32(ks2_a, 0);
        let others: Vec<NonceSample> = samples
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != ref_idx)
            .map(|(_, s)| *s)
            .collect();

        let found = states.into_par_iter().find_map_any(|mut st| {
            lfsr_rollback_word(&mut st, 0, false);
            lfsr_rollback_word(&mut st, reference.nr, true);
            lfsr_rollback_word(&mut st, reference.uid ^ reference.nt, false);
            let key = Crypto1Key::from_u64(crypto1_get_lfsr(&st));
            if others.iter().any(|other| verify_key(key, other)) {
                Some(key)
            } else {
                None
            }
        });

        if let Some(key) = found {
            let matched = samples.iter().filter(|s| verify_key(key, s)).count();
            return Some(GroupRecovery {
                key,
                matched,
                total: samples.len(),
            });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // Live capture from a device detection log (records 0 and 1).
    fn sample(nt: u32, nr: u32, ar: u32) -> NonceSample {
        NonceSample::new(0x2B536563, nt, nr, ar)
    }

    #[test]
    fn recovers_live_key() {
        let a = sample(0xD6713998, 0xC3F514D6, 0x6BBDB8FA);
        let b = sample(0xB21D7524, 0x30021C0F, 0x5EDE754A);
        let key = mfkey32v2(&a, &b).expect("key");
        assert_eq!(key.to_u64(), 0xd3f7d3f7d3f7);
    }

    #[test]
    fn recovers_key_and_counts_matches_in_group() {
        let samples = [
            sample(0xD6713998, 0xC3F514D6, 0x6BBDB8FA),
            // Corrupted record must not prevent recovery from the group.
            sample(0xEEA91190, 0x6004D13D, 0xB141431C),
            sample(0xB21D7524, 0x30021C0F, 0x5EDE754A),
            sample(0x0E493130, 0x0142F22D, 0x566A740A),
        ];
        let result = recover_key_for_group(&samples).expect("key");
        assert_eq!(result.key.to_u64(), 0xd3f7d3f7d3f7);
        assert_eq!(result.matched, 3);
        assert_eq!(result.total, 4);
    }

    #[test]
    fn rejects_mismatched_uid() {
        let a = sample(0xD6713998, 0xC3F514D6, 0x6BBDB8FA);
        let b = NonceSample::new(0x29A95007, 0xB21D7524, 0x30021C0F, 0x5EDE754A);
        assert!(mfkey32v2(&a, &b).is_none());
    }

    #[test]
    fn verify_key_rejects_corrupted_sample() {
        let key = Crypto1Key::from_u64(0xd3f7d3f7d3f7);
        let good = sample(0xD6713998, 0xC3F514D6, 0x6BBDB8FA);
        let bad = sample(0xEEA91190, 0x6004D13D, 0xB141431C);
        assert!(verify_key(key, &good));
        assert!(!verify_key(key, &bad));
    }
}
