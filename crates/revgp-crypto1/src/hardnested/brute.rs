//! Bitsliced Crypto1 brute force core for hardnested.
//!
//! Port of Proxmark3's `hardnested_bf_core.c` / `hardnested_bruteforce.c`
//! using 64-way u64 bitslicing (the reference NOSIMD width). Work is
//! distributed over candidate buckets and odd states with rayon.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rayon::prelude::*;

use crate::crypto1::{
    Crypto1State, crypto1_byte, crypto1_get_lfsr, evenparity8, filter, lfsr_rollback_byte,
};

use super::{NonceBucket, StateList};

#[inline(always)]
fn f20a(a: u64, b: u64, c: u64, d: u64) -> u64 {
    ((a | b) ^ (a & d)) ^ (c & ((a ^ b) | d))
}

#[inline(always)]
fn f20b(a: u64, b: u64, c: u64, d: u64) -> u64 {
    ((a & b) | c) ^ ((a ^ b) & (c | d))
}

#[inline(always)]
fn f20c(a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    (a | ((b | e) & (d ^ e))) ^ ((a ^ (b & d)) & ((c ^ d) | (b & e)))
}

#[inline(always)]
fn tz8(x: u8) -> u32 {
    if x == 0 { 8 } else { x.trailing_zeros() }
}

pub struct BruteNonces {
    pub nonces: Vec<[u64; 24]>,
    pub pars: Vec<[u64; 4]>,
    pub second_bytes: Vec<u8>,
    pub count: usize,
}

impl BruteNonces {
    fn from_entries(entries: &[super::NonceEntry]) -> Self {
        // Pick up to four nonces with the most common second-byte prefixes
        // first. This is only an ordering optimisation; all nonces are kept.
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_by_key(|&i| {
            let b = ((entries[i].nonce_enc >> 16) & 0xff) as u8;
            // prefer bytes with low bits shared with some other entry
            let mut best = 0u32;
            for (j, e) in entries.iter().enumerate() {
                if j != i {
                    let b2 = ((e.nonce_enc >> 16) & 0xff) as u8;
                    best = best.max(tz8(b ^ b2));
                }
            }
            (u8::MAX - b, std::cmp::Reverse(best))
        });
        // Greedy selection of the best chain of 4 prefix-sharing nonces.
        if entries.len() > 4 {
            let mut used = vec![false; entries.len()];
            let mut chosen = Vec::with_capacity(4);
            let mut prev: Option<u8> = None;
            for _ in 0..4 {
                let mut best_idx = None;
                let mut best_score = -1i32;
                for i in 0..entries.len() {
                    if used[i] {
                        continue;
                    }
                    let b = ((entries[i].nonce_enc >> 16) & 0xff) as u8;
                    let score = match prev {
                        Some(p) => tz8(p ^ b) as i32,
                        None => 0,
                    };
                    if score > best_score {
                        best_score = score;
                        best_idx = Some(i);
                    }
                }
                let idx = best_idx.unwrap();
                used[idx] = true;
                chosen.push(idx);
                prev = Some(((entries[idx].nonce_enc >> 16) & 0xff) as u8);
            }
            let mut rest: Vec<usize> = (0..entries.len()).filter(|i| !used[*i]).collect();
            chosen.append(&mut rest);
            order = chosen;
        }

        let mut nonces = Vec::with_capacity(entries.len());
        let mut pars = Vec::with_capacity(entries.len());
        let mut second_bytes = Vec::with_capacity(entries.len());
        for idx in order {
            let e = entries[idx];
            second_bytes.push(((e.nonce_enc >> 16) & 0xff) as u8);
            let mut bits = [0u64; 24];
            let swapped = (e.nonce_enc << 8).swap_bytes();
            for bit_idx in 0..24 {
                let bit = (swapped >> (23 - bit_idx)) & 1;
                bits[bit_idx] = if bit != 0 { u64::MAX } else { 0 };
            }
            nonces.push(bits);
            let mut p = [0u64; 4];
            for bit_idx in 0..4 {
                let bit = (e.par_enc >> (3 - bit_idx)) & 1;
                p[bit_idx] = if bit != 0 { u64::MAX } else { 0 };
            }
            pars.push(p);
        }
        let count = nonces.len();
        Self {
            nonces,
            pars,
            second_bytes,
            count,
        }
    }
}

struct EvenBlock {
    bits: [u64; 24],
    feedback: u64,
    start: usize,
    size: usize,
}

pub fn verify_key(
    cuid: u32,
    nonces: &[NonceBucket],
    best_first_bytes: &[u8; 256],
    odd: u32,
    even: u32,
) -> bool {
    let best0 = best_first_bytes[0];
    let in_byte0 = (cuid >> 24) ^ best0 as u32;
    for test_first_byte in 1..256usize {
        let bucket = &nonces[best_first_bytes[test_first_byte] as usize];
        for ne in &bucket.entries {
            let mut pcs = Crypto1State::new(odd, even);
            lfsr_rollback_byte(&mut pcs, in_byte0 as u8, true);
            for byte_pos in (0..4).rev() {
                let test_par_enc_bit = (ne.par_enc >> byte_pos) & 1;
                let test_byte_enc = ((ne.nonce_enc >> (8 * byte_pos)) & 0xff) as u8;
                let ks = crypto1_byte(&mut pcs, test_byte_enc, true);
                let test_byte_dec = ks ^ test_byte_enc;
                let ks_par = filter(pcs.odd);
                let test_par_enc2 = ks_par ^ evenparity8(test_byte_dec);
                if test_par_enc_bit != test_par_enc2 {
                    return false;
                }
            }
        }
    }
    true
}

fn brute_bucket(
    cuid: u32,
    bn: &BruteNonces,
    nonce_buckets: &[NonceBucket],
    best_first_bytes: &[u8; 256],
    cand: &StateList,
    stop: &AtomicBool,
    tested: &AtomicU64,
) -> Option<u64> {
    if cand.odd.is_empty() || cand.even.is_empty() {
        return None;
    }
    let best_byte = best_first_bytes[0];

    let mut blocks: Vec<EvenBlock> = Vec::new();
    for chunk in cand.even.chunks(64) {
        let size = chunk.len();
        let mut bits = [0u64; 24];
        for (slice_idx, &e) in chunk.iter().enumerate() {
            let mut x = e;
            for b in bits.iter_mut() {
                if x & 1 != 0 {
                    *b |= 1u64 << slice_idx;
                }
                x >>= 1;
            }
        }
        let last = *cand.even.last().unwrap();
        for slice_idx in size..64 {
            let mut x = last;
            for b in bits.iter_mut() {
                if x & 1 != 0 {
                    *b |= 1u64 << slice_idx;
                }
                x >>= 1;
            }
        }
        let feedback = bits[23] ^ bits[18] ^ bits[17] ^ bits[16] ^ bits[11] ^ bits[2];
        blocks.push(EvenBlock {
            bits,
            feedback,
            start: 0,
            size,
        });
    }
    // assign cumulative start offsets
    let mut off = 0usize;
    for b in blocks.iter_mut() {
        b.start = off;
        off += b.size;
    }

    let mut bucket_states_tested = 0u64;
    for &o in cand.odd.iter() {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let odd_feedback: u64 = if (o & 0x29ce5c).count_ones() & 1 != 0 {
            u64::MAX
        } else {
            0
        };
        let mut states = [0u64; 72];
        {
            let mut x = o;
            let mut state_idx = 0usize;
            while state_idx < 48 {
                states[24 + state_idx] = if x & 1 != 0 { u64::MAX } else { 0 };
                x >>= 1;
                state_idx += 2;
            }
        }

        let mut f20b2_arr = [0u64; 16];
        let mut f20b3_arr = [0u64; 8];
        // state_p in the reference points at states[24], so state_p[47 - x]
        // maps to states[24 + 47 - x].
        let si = |x: isize| -> usize { (24 + 47 - x) as usize };
        f20b2_arr[0] = f20b(
            states[si(25)],
            states[si(27)],
            states[si(29)],
            states[si(31)],
        );
        f20b3_arr[0] = f20b(
            states[si(41)],
            states[si(43)],
            states[si(45)],
            states[si(47)],
        );

        let mut ksb = [0u64; 8];
        ksb[0] = f20c(
            f20a(
                states[si(9)],
                states[si(11)],
                states[si(13)],
                states[si(15)],
            ),
            f20b(
                states[si(17)],
                states[si(19)],
                states[si(21)],
                states[si(23)],
            ),
            f20b2_arr[0],
            f20a(
                states[si(33)],
                states[si(35)],
                states[si(37)],
                states[si(39)],
            ),
            f20b3_arr[0],
        );

        for block in &blocks {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            for state_idx in (1..48).step_by(2) {
                states[24 + state_idx] = block.bits[state_idx / 2];
            }
            let fbb0 = odd_feedback ^ block.feedback;
            let mut fbb = [0u64; 8];
            fbb[0] = fbb0;
            let mut results: u64 = u64::MAX;
            let mut par = [0u64; 8];
            par[0] = 0;
            let mut next_common_bits = 0u32;
            let mut failed = false;

            for tests in 0..bn.count {
                let common_bits = next_common_bits;
                next_common_bits = if tests + 1 < bn.count {
                    tz8(bn.second_bytes[tests] ^ bn.second_bytes[tests + 1])
                } else {
                    0
                };
                let mut parity_bit_idx = 1usize;
                let mut fb_bits = fbb[common_bits as usize];
                let mut ks_bits = ksb[common_bits as usize];
                let mut parity_bit_vector = par[common_bits as usize];
                let mut sp: isize = 24 - common_bits as isize;
                let mut ks_idx = 23i32 - common_bits as i32;
                let mut aborted = false;
                while ks_idx >= 0 {
                    let encrypted_nonce_bit_vector = bn.nonces[tests][ks_idx as usize];
                    let decrypted_nonce_bit_vector = encrypted_nonce_bit_vector ^ ks_bits;
                    parity_bit_vector ^= decrypted_nonce_bit_vector;
                    sp -= 1;
                    states[sp as usize] = fb_bits ^ decrypted_nonce_bit_vector;

                    let idx = |x: isize| -> u64 { states[(sp + 47 - x) as usize] };
                    let f20a_2 = f20a(idx(33), idx(35), idx(37), idx(39));
                    let f20b_3 = f20b(idx(41), idx(43), idx(45), idx(47));
                    let f20a_1;
                    let f20b_1;
                    let f20b_2v;
                    if ks_idx > 24 - 8 {
                        f20a_1 = f20a(idx(9), idx(11), idx(13), idx(15));
                        f20b_1 = f20b(idx(17), idx(19), idx(21), idx(23));
                        f20b_2v = f20b(idx(25), idx(27), idx(29), idx(31));
                        f20b2_arr[24 - ks_idx as usize] = f20b_2v;
                        f20b3_arr[24 - ks_idx as usize] = f20b_3;
                    } else if ks_idx > 24 - 16 {
                        f20a_1 = f20a(idx(9), idx(11), idx(13), idx(15));
                        f20b_1 = f20b2_arr[(24 - ks_idx as usize - 8) as usize];
                        f20b_2v = f20b(idx(25), idx(27), idx(29), idx(31));
                        f20b2_arr[(24 - ks_idx as usize) as usize] = f20b_2v;
                    } else if ks_idx > 24 - 24 {
                        f20a_1 = f20a(idx(9), idx(11), idx(13), idx(15));
                        f20b_1 = f20b2_arr[(24 - ks_idx as usize - 8) as usize];
                        f20b_2v = f20b3_arr[24 - ks_idx as usize - 16];
                    } else {
                        f20a_1 = f20a(idx(9), idx(11), idx(13), idx(15));
                        f20b_1 = f20b(idx(17), idx(19), idx(21), idx(23));
                        f20b_2v = f20b(idx(25), idx(27), idx(29), idx(31));
                    }
                    ks_bits = f20c(f20a_1, f20b_1, f20b_2v, f20a_2, f20b_3);

                    if (ks_idx & 0x07) == 0 {
                        let encrypted_parity_bit_vector = bn.pars[tests][parity_bit_idx];
                        parity_bit_idx += 1;
                        let decrypted_parity_bit_vector = encrypted_parity_bit_vector ^ ks_bits;
                        results &= (!parity_bit_vector) ^ decrypted_parity_bit_vector;
                        if results == 0 {
                            aborted = true;
                            break;
                        }
                        parity_bit_vector = 0;
                    }
                    if ks_idx != 0 {
                        fb_bits = idx(0)
                            ^ idx(5)
                            ^ idx(9)
                            ^ idx(10)
                            ^ idx(12)
                            ^ idx(14)
                            ^ idx(15)
                            ^ idx(17)
                            ^ idx(19)
                            ^ idx(24)
                            ^ idx(25)
                            ^ idx(27)
                            ^ idx(29)
                            ^ idx(35)
                            ^ idx(39)
                            ^ idx(41)
                            ^ idx(42)
                            ^ idx(43);
                    }
                    let bit = 24 - ks_idx;
                    if bit <= (next_common_bits.min(7)) as i32 {
                        let bi = bit as usize;
                        if bi < 8 {
                            fbb[bi] = fb_bits;
                            ksb[bi] = ks_bits;
                            par[bi] = parity_bit_vector;
                        }
                    }
                    ks_idx -= 1;
                }
                if aborted {
                    failed = true;
                    break;
                }
            }

            if !failed && results != 0 {
                let mut bits = results;
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    if bit < block.size {
                        let even = cand.even[block.start + bit];
                        if verify_key(cuid, nonce_buckets, best_first_bytes, o, even) {
                            let mut pcs = Crypto1State::new(o, even);
                            lfsr_rollback_byte(
                                &mut pcs,
                                ((cuid >> 24) ^ best_byte as u32) as u8,
                                true,
                            );
                            let key = crypto1_get_lfsr(&pcs) & 0x0000_ffff_ffff_ffff;
                            stop.store(true, Ordering::Relaxed);
                            tested.fetch_add(bucket_states_tested, Ordering::Relaxed);
                            return Some(key);
                        }
                    }
                    bits &= bits - 1;
                }
            }
            bucket_states_tested += block.size as u64;
        }
    }
    tested.fetch_add(bucket_states_tested, Ordering::Relaxed);
    None
}

pub fn brute_force(
    cuid: u32,
    nonces: &[NonceBucket],
    best_first_bytes: &[u8; 256],
    candidates: &[StateList],
) -> Option<u64> {
    let best_byte = best_first_bytes[0];
    let bn = BruteNonces::from_entries(&nonces[best_byte as usize].entries);
    if bn.count == 0 {
        return None;
    }
    let stop = AtomicBool::new(false);
    let tested = AtomicU64::new(0);
    let found = AtomicU64::new(0);

    candidates
        .par_iter()
        .filter(|c| !c.odd.is_empty() && !c.even.is_empty())
        .for_each(|cand| {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Some(key) =
                brute_bucket(cuid, &bn, nonces, best_first_bytes, cand, &stop, &tested)
            {
                found.store(key, Ordering::Relaxed);
            }
        });

    let k = found.load(Ordering::Relaxed);
    if k != 0 || stop.load(Ordering::Relaxed) {
        Some(k)
    } else {
        None
    }
}
