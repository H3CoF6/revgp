//! Offline hardnested solver, ported from Proxmark3 `cmdhfmfhard.c`.

use rayon::prelude::*;
use std::path::Path;

use crate::crypto1::{crypto1_byte, crypto1_create, filter, oddparity8};
use crate::key::Crypto1Key;

use super::bitarray::{BitArray, STATES_24, next_state};
use super::brute::brute_force;
use super::tables::{LoadedTables, load_tables};
use super::{EVEN, NUM_PART_SUMS, NUM_SUMS, NonceBucket, NonceEntry, ODD, SUMS, StateList};

const CHECK_1ST_BYTES: u8 = 0x01;
const CHECK_2ND_BYTES: u8 = 0x02;

#[derive(Debug)]
pub enum HardnestedError {
    Io(std::io::Error),
    InvalidFormat(String),
    Unsupported(String),
    NotFound,
}

impl std::fmt::Display for HardnestedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HardnestedError::Io(e) => write!(f, "I/O error: {e}"),
            HardnestedError::InvalidFormat(s) => write!(f, "invalid nonce file: {s}"),
            HardnestedError::Unsupported(s) => write!(f, "unsupported: {s}"),
            HardnestedError::NotFound => write!(f, "key not found"),
        }
    }
}

impl std::error::Error for HardnestedError {}

impl From<std::io::Error> for HardnestedError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// One encrypted tag nonce with its encrypted 4-bit parity nibble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardnestedNonce {
    pub nonce_enc: u32,
    pub par_enc: u8,
}

/// Parsed PM3 hardnested nonce file.
#[derive(Clone, Debug)]
pub struct NonceFile {
    pub cuid: u32,
    pub block: u8,
    pub key_type: u8,
    pub nonces: Vec<HardnestedNonce>,
}

/// Read the PM3 binary format: 6-byte header (`cuid` BE32, target block,
/// target key type) followed by 9-byte records (`nt1` BE32, `nt2` BE32,
/// parity nibbles: high for `nt1`, low for `nt2`).
pub fn read_nonce_file(path: impl AsRef<Path>) -> Result<NonceFile, HardnestedError> {
    let data = std::fs::read(path)?;
    if data.len() < 6 {
        return Err(HardnestedError::InvalidFormat(
            "file shorter than 6-byte header".into(),
        ));
    }
    let cuid = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let block = data[4];
    let key_type = data[5];
    let mut nonces = Vec::new();
    let mut off = 6usize;
    while off + 9 <= data.len() {
        let nt1 = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let nt2 = u32::from_be_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
        let par = data[off + 8];
        nonces.push(HardnestedNonce {
            nonce_enc: nt1,
            par_enc: par >> 4,
        });
        nonces.push(HardnestedNonce {
            nonce_enc: nt2,
            par_enc: par & 0x0f,
        });
        off += 9;
    }
    if off != data.len() {
        return Err(HardnestedError::InvalidFormat(format!(
            "trailing {} bytes after nonce records",
            data.len() - off
        )));
    }
    Ok(NonceFile {
        cuid,
        block,
        key_type,
        nonces,
    })
}

#[inline(always)]
fn partial_sum_property(state: u32, odd_even: usize) -> u16 {
    let mut st = [0u32; 16];
    let mut ps = [0u16; 16];
    st[0] = state;
    ps[0] = if odd_even == ODD {
        filter(state) as u16
    } else {
        0
    };
    let mut n = 1usize;
    for _ in 0..4 {
        for k in (0..n).rev() {
            let s0 = st[k] << 1;
            let s1 = s0 | 1;
            let p = ps[k];
            st[2 * k] = s0;
            st[2 * k + 1] = s1;
            ps[2 * k] = p ^ (filter(s0) as u16);
            ps[2 * k + 1] = p ^ (filter(s1) as u16);
        }
        n *= 2;
    }
    let mut sum = 0u16;
    if odd_even == ODD {
        for &x in &ps {
            sum += x ^ 1;
        }
    } else {
        for &x in &ps {
            sum += x;
        }
    }
    sum
}

fn reverse_u8(b: u8) -> u8 {
    b.reverse_bits()
}

#[inline(always)]
fn invariant_holds(byte_diff: u8, state1: u32, state2: u32, bit: u8, state_bit: u8) -> bool {
    let j_1_bit_mask = 0x01u8 << (bit - 1);
    let bit_diff = byte_diff & j_1_bit_mask;
    let filter_diff =
        filter(state1 >> (4 - state_bit as u32)) ^ filter(state2 >> (4 - state_bit as u32));
    let mask_y12_y13 = 0xc0u32 >> state_bit;
    let state_bits_diff = (state1 ^ state2) & mask_y12_y13;
    let all_diff = (bit_diff as u32 ^ state_bits_diff ^ filter_diff as u32).count_ones() & 1;
    all_diff == 0
}

#[inline(always)]
fn invalid_state(byte_diff: u8, state1: u32, state2: u32, bit: u8, state_bit: u8) -> bool {
    let j_bit_mask = 0x01u8 << bit;
    let bit_diff = byte_diff & j_bit_mask;
    let mask_y13_y16 = 0x48u32 >> state_bit;
    let state_bits_diff = (state1 ^ state2) & mask_y13_y16;
    let all_diff = (bit_diff as u32 ^ state_bits_diff).count_ones() & 1;
    all_diff != 0
}

fn remaining_bits_match(
    num_common_bits: u8,
    byte_diff: u8,
    state1: u32,
    state2: u32,
    odd_even: usize,
) -> bool {
    if odd_even == ODD {
        if num_common_bits <= 0 && !invariant_holds(byte_diff, state1, state2, 1, 0) {
            return true;
        }
        if num_common_bits <= 1 && invalid_state(byte_diff, state1, state2, 1, 0) {
            return false;
        }
        if num_common_bits <= 2 && !invariant_holds(byte_diff, state1, state2, 3, 1) {
            return true;
        }
        if num_common_bits <= 3 && invalid_state(byte_diff, state1, state2, 3, 1) {
            return false;
        }
        if num_common_bits <= 4 && !invariant_holds(byte_diff, state1, state2, 5, 2) {
            return true;
        }
        if num_common_bits <= 5 && invalid_state(byte_diff, state1, state2, 5, 2) {
            return false;
        }
        if num_common_bits <= 6 && !invariant_holds(byte_diff, state1, state2, 7, 3) {
            return true;
        }
        if num_common_bits <= 7 && invalid_state(byte_diff, state1, state2, 7, 3) {
            return false;
        }
    } else {
        if num_common_bits <= 0 && invalid_state(byte_diff, state1, state2, 0, 0) {
            return false;
        }
        if num_common_bits <= 1 && !invariant_holds(byte_diff, state1, state2, 2, 1) {
            return true;
        }
        if num_common_bits <= 2 && invalid_state(byte_diff, state1, state2, 2, 1) {
            return false;
        }
        if num_common_bits <= 3 && !invariant_holds(byte_diff, state1, state2, 4, 2) {
            return true;
        }
        if num_common_bits <= 4 && invalid_state(byte_diff, state1, state2, 4, 2) {
            return false;
        }
        if num_common_bits <= 5 && !invariant_holds(byte_diff, state1, state2, 6, 3) {
            return true;
        }
        if num_common_bits <= 6 && invalid_state(byte_diff, state1, state2, 6, 3) {
            return false;
        }
    }
    true
}

fn apply_bitflip_tables(bucket: &mut NonceBucket, matched: &[u16], tables: &LoadedTables) {
    for bitflip in matched {
        bucket.bitflips[*bitflip as usize] = 1;
    }
    const CHUNK: usize = 2048; // 8 KiB per bucket slice
    for oe in 0..2 {
        let tbls: Vec<&[u32]> = matched
            .iter()
            .filter_map(|&b| {
                tables.arrays[oe][b as usize]
                    .as_ref()
                    .map(|t| t.0.as_slice())
            })
            .collect();
        if tbls.is_empty() {
            continue;
        }
        let old = bucket.num_states_bitarray[oe];
        let bits = &mut bucket.states_bitarray[oe].0;
        let mut new_count = 0u32;
        let mut start = 0usize;
        while start < bits.len() {
            let end = (start + CHUNK).min(bits.len());
            let slice = &mut bits[start..end];
            for tbl in &tbls {
                let src = &tbl[start..end];
                for (a, b) in slice.iter_mut().zip(src.iter()) {
                    *a &= *b;
                }
            }
            for a in slice.iter() {
                new_count += a.count_ones();
            }
            start = end;
        }
        bucket.num_states_bitarray[oe] = new_count;
        if new_count != old {
            bucket.all_bitflips_dirty[oe] = true;
        }
    }
}

pub struct Solver {
    cuid: u32,
    nonces: Vec<NonceBucket>,
    first_byte_num: u32,
    first_byte_sum_raw: u16,
    first_byte_sum_idx: usize,
    stage: u8,
    part_sum_a0: Vec<Vec<BitArray>>,
    part_sum_a8: Vec<Vec<BitArray>>,
    part_sum_count: [[[u32; NUM_PART_SUMS]; NUM_PART_SUMS]; 2],
    sum_a0: Vec<Vec<BitArray>>,
    all_bitflips: [BitArray; 2],
    num_all_bitflips: [u32; 2],
    all_bitflips_dirty: [bool; 2],
    my_p_k: [f32; NUM_SUMS],
    best_first_bytes: [u8; 256],
    best_first_byte_smallest: u8,
    red_queue: [f32; 4],
    brute_force_per_second: f32,
    sample_period: f32,
    num_acquired_nonces: u32,
}

impl Solver {
    fn new(cuid: u32) -> Self {
        let nonces: Vec<NonceBucket> = (0..256).map(|_| NonceBucket::new()).collect();
        let mut solver = Self {
            cuid,
            nonces,
            first_byte_num: 0,
            first_byte_sum_raw: 0,
            first_byte_sum_idx: 0,
            stage: CHECK_1ST_BYTES,
            part_sum_a0: Vec::new(),
            part_sum_a8: Vec::new(),
            part_sum_count: [[[0u32; NUM_PART_SUMS]; NUM_PART_SUMS]; 2],
            sum_a0: Vec::new(),
            all_bitflips: [BitArray::new_set(), BitArray::new_set()],
            num_all_bitflips: [1 << 24, 1 << 24],
            all_bitflips_dirty: [false, false],
            my_p_k: [0.0; NUM_SUMS],
            best_first_bytes: std::array::from_fn(|i| i as u8),
            best_first_byte_smallest: 0,
            red_queue: [0.0; 4],
            brute_force_per_second: 0.0,
            sample_period: 0.0,
            num_acquired_nonces: 0,
        };
        solver.init_part_sum();
        solver.update_reduction_rate(0.0, true);
        solver
    }

    fn init_part_sum(&mut self) {
        self.part_sum_a0 = (0..2)
            .map(|_| (0..NUM_PART_SUMS).map(|_| BitArray::new_clear()).collect())
            .collect();
        self.part_sum_a8 = (0..2)
            .map(|_| (0..NUM_PART_SUMS).map(|_| BitArray::new_clear()).collect())
            .collect();

        for oe in 0..2 {
            for state in 0..(1u32 << 20) {
                let ps = (partial_sum_property(state, oe) / 2) as usize;
                let word = &mut self.part_sum_a0[oe][ps].0[(state >> 1) as usize];
                *word |= if state & 1 != 0 {
                    0x0000_ffff
                } else {
                    0xffff_0000
                };
                self.part_sum_a8[oe][ps].set(state);
            }
            for ps in 0..NUM_PART_SUMS {
                for high in 1..16usize {
                    let start = high << 15;
                    self.part_sum_a8[oe][ps].0.copy_within(0..(1 << 15), start);
                }
            }
        }

        // sum(a0) bitsets, ported from init_sum_bitarrays()
        self.sum_a0 = (0..2)
            .map(|_| (0..NUM_SUMS).map(|_| BitArray::new_clear()).collect())
            .collect();
        for p in 0..NUM_PART_SUMS {
            for q in 0..NUM_PART_SUMS {
                let sum_a0 = 2 * p * (16 - 2 * q) + (16 - 2 * p) * 2 * q;
                let idx = SUMS
                    .iter()
                    .position(|&s| s as usize == sum_a0)
                    .expect("sum_a0 in table");
                self.sum_a0[EVEN][idx].or_assign(&self.part_sum_a0[EVEN][q].0);
                self.sum_a0[ODD][idx].or_assign(&self.part_sum_a0[ODD][p].0);
            }
        }
    }

    fn add_nonce(&mut self, nonce_enc: u32, par_enc: u8) -> usize {
        let first_byte = (nonce_enc >> 24) as usize;
        let bucket = &mut self.nonces[first_byte];
        let second_key = nonce_enc & 0x00ff_0000;
        let idx = bucket
            .entries
            .partition_point(|e| (e.nonce_enc & 0x00ff_0000) < second_key);
        if idx < bucket.entries.len() && (bucket.entries[idx].nonce_enc & 0x00ff_0000) == second_key
        {
            return 0;
        }
        let was_empty = bucket.entries.is_empty();
        bucket.entries.insert(
            idx,
            NonceEntry {
                nonce_enc,
                par_enc: par_enc & 0x0f,
            },
        );
        bucket.num += 1;
        if was_empty {
            self.first_byte_num += 1;
            self.first_byte_sum_raw = self.first_byte_sum_raw.wrapping_add(
                (((nonce_enc & 0xff00_0000) | ((par_enc as u32) & 0x08)).count_ones() & 1) as u16,
            );
        }
        bucket.sum = bucket.sum.wrapping_add(
            ((((nonce_enc & 0x00ff_0000) | ((par_enc as u32) & 0x04)).count_ones()) & 1) as u16,
        );
        bucket.sum_a8_guess_dirty = true;
        1
    }

    fn load_nonces(&mut self, nonces: &[HardnestedNonce]) -> Result<(), HardnestedError> {
        for n in nonces {
            self.add_nonce(n.nonce_enc, n.par_enc);
            self.num_acquired_nonces += 1;
        }
        Ok(())
    }

    fn check_for_bitflip_properties(&mut self, tables: &LoadedTables) {
        let do_stage1 = self.stage & CHECK_1ST_BYTES != 0;
        let do_stage2 = self.stage & CHECK_2ND_BYTES != 0;

        if do_stage1 {
            // Detect all matching first-byte bitflip properties in parallel
            // (read-only pass over the nonce buckets).
            let n1 = tables.num_1st_byte_effective;
            let matches1: Vec<Vec<u16>> = (0..256usize)
                .into_par_iter()
                .map(|i| {
                    let mut out = Vec::new();
                    let b1 = &self.nonces[i];
                    if b1.entries.is_empty() {
                        return out;
                    }
                    let parity1 = b1.entries[0].par_enc >> 3;
                    let mut local_flips = [false; 0x400];
                    for idx in 0..n1 {
                        let bitflip = tables.all_effective[idx] as usize;
                        let partner = i ^ (bitflip & 0xff);
                        if local_flips[bitflip]
                            || local_flips[bitflip ^ 0x100]
                            || self.nonces[partner].entries.is_empty()
                        {
                            continue;
                        }
                        let parity2 = self.nonces[partner].entries[0].par_enc >> 3;
                        if (parity1 == parity2 && (bitflip & 0x100) == 0)
                            || (parity1 != parity2 && (bitflip & 0x100) != 0)
                        {
                            local_flips[bitflip] = true;
                            out.push(bitflip as u16);
                        }
                    }
                    out
                })
                .collect();
            // Apply the matched table filters. Each bucket is independent.
            // Loop chunks outermost so each 2 MB bucket stays cache-resident
            // while streaming the matched tables, and count once at the end.
            self.nonces
                .par_iter_mut()
                .zip(matches1.into_par_iter())
                .for_each(|(bucket, matched)| {
                    apply_bitflip_tables(bucket, &matched, tables);
                });
            if do_stage2 {
                self.stage &= !CHECK_1ST_BYTES;
            }
        }

        if do_stage2 {
            let start_idx = tables.num_1st_byte_effective;
            let all_effective = &tables.all_effective;
            let matches2: Vec<Vec<u16>> = (0..256usize)
                .into_par_iter()
                .map(|i| {
                    let mut out = Vec::new();
                    let entries = &self.nonces[i].entries;
                    if entries.is_empty() {
                        return out;
                    }
                    let mut par_by_b = [0xffu8; 256];
                    for e in entries {
                        par_by_b[((e.nonce_enc >> 16) & 0xff) as usize] = e.par_enc;
                    }
                    for &flip in &all_effective[start_idx..] {
                        let bitflip = flip as usize;
                        if self.nonces[i].bitflips[bitflip] != 0 {
                            continue;
                        }
                        let mask = (bitflip & 0xff) as u8;
                        let invert = (bitflip & 0x100) != 0;
                        let mut hit = false;
                        for e in entries {
                            let j = ((e.nonce_enc >> 16) & 0xff) as u8;
                            let p2 = par_by_b[(j ^ mask) as usize];
                            if p2 == 0xff {
                                continue;
                            }
                            let p1 = (e.par_enc >> 2) & 1;
                            let p2 = (p2 >> 2) & 1;
                            let equal = p1 == p2;
                            if equal != invert {
                                hit = true;
                                break;
                            }
                        }
                        if hit {
                            out.push(flip);
                        }
                    }
                    out
                })
                .collect();
            self.nonces
                .par_iter_mut()
                .zip(matches2.into_par_iter())
                .for_each(|(bucket, matched)| {
                    apply_bitflip_tables(bucket, &matched, tables);
                });
        }
    }

    fn update_allbitflips_array(&mut self) {
        if self.stage & CHECK_2ND_BYTES == 0 {
            return;
        }
        for oe in 0..2 {
            let dirty: Vec<usize> = (0..256usize)
                .filter(|&i| self.nonces[i].all_bitflips_dirty[oe])
                .collect();
            if dirty.is_empty() {
                continue;
            }
            for &i in &dirty {
                self.nonces[i].all_bitflips_dirty[oe] = false;
            }
            let old_count = self.num_all_bitflips[oe];
            // Equivalent to repeated low20_and_count over the dirty buckets,
            // parallelized over chunks of the 2^24-bit bitset.
            let states: Vec<&[u32]> = dirty
                .iter()
                .map(|&i| self.nonces[i].states_bitarray[oe].0.as_slice())
                .collect();
            let bits = &mut self.all_bitflips[oe].0;
            let counts: Vec<u32> = bits
                .par_chunks_mut(1 << 12)
                .enumerate()
                .map(|(chunk_idx, chunk)| {
                    let base = chunk_idx << 12;
                    let mut count = 0u32;
                    for (k, word) in chunk.iter_mut().enumerate() {
                        let idx = base + k;
                        let mut a = *word;
                        for st in &states {
                            let b = st[idx];
                            if (b & 0xffff) == 0 {
                                a &= 0xffff_0000;
                            }
                            if (b >> 16) == 0 {
                                a &= 0x0000_ffff;
                            }
                        }
                        *word = a;
                        count += a.count_ones();
                    }
                    count
                })
                .collect();
            let new_count: u32 = counts.into_iter().sum();
            self.num_all_bitflips[oe] = new_count;
            if new_count != old_count {
                self.all_bitflips_dirty[oe] = true;
            }
        }
    }

    fn update_sum_bitarrays(&mut self, oe: usize) {
        if !self.all_bitflips_dirty[oe] {
            return;
        }
        {
            let all = &self.all_bitflips[oe].0;
            self.part_sum_a0[oe]
                .par_iter_mut()
                .for_each(|b| b.and_assign(all));
            self.part_sum_a8[oe]
                .par_iter_mut()
                .for_each(|b| b.and_assign(all));
        }
        {
            let all = &self.all_bitflips[oe].0;
            self.nonces.par_iter_mut().for_each(|bucket| {
                let c = bucket.states_bitarray[oe].and_assign_count(all);
                bucket.num_states_bitarray[oe] = c;
            });
        }
        // Count pair intersections for the coarse state estimate.
        let a0s = &self.part_sum_a0[oe];
        let a8s = &self.part_sum_a8[oe];
        let counts: Vec<u32> = (0..NUM_PART_SUMS)
            .into_par_iter()
            .flat_map(|a0| {
                (0..NUM_PART_SUMS)
                    .map(move |a8| a0s[a0].count_and(&a8s[a8].0))
                    .collect::<Vec<u32>>()
            })
            .collect();
        for a0 in 0..NUM_PART_SUMS {
            for a8 in 0..NUM_PART_SUMS {
                self.part_sum_count[oe][a0][a8] += counts[a0 * NUM_PART_SUMS + a8];
            }
        }
        self.all_bitflips_dirty[oe] = false;
    }

    fn estimated_num_states_coarse(&self, sum_a0: u16, sum_a8: u16) -> u64 {
        let mut total = 0u64;
        for p in 0..NUM_PART_SUMS {
            for q in 0..NUM_PART_SUMS {
                if 2 * p * (16 - 2 * q) + (16 - 2 * p) * 2 * q == sum_a0 as usize {
                    for r in 0..NUM_PART_SUMS {
                        for s in 0..NUM_PART_SUMS {
                            if 2 * r * (16 - 2 * s) + (16 - 2 * r) * 2 * s == sum_a8 as usize {
                                total += self.part_sum_count[ODD][p][r] as u64
                                    * self.part_sum_count[EVEN][q][s] as u64;
                            }
                        }
                    }
                }
            }
        }
        total
    }

    fn estimated_num_states_part_sum(&self, first_byte: u8, p: usize, r: usize, oe: usize) -> u32 {
        if oe == ODD {
            self.part_sum_a0[oe][p].count_and3(
                &self.part_sum_a8[oe][r].0,
                &self.nonces[first_byte as usize].states_bitarray[oe].0,
            )
        } else {
            self.part_sum_a0[oe][p].count_and4(
                &self.part_sum_a8[oe][r].0,
                &self.nonces[first_byte as usize].states_bitarray[oe].0,
                &self.nonces[(first_byte ^ 0x80) as usize].states_bitarray[oe].0,
            )
        }
    }

    fn estimated_num_states(&self, first_byte: u8, sum_a0: u16, sum_a8: u16) -> u64 {
        let mut total = 0u64;
        for p in 0..NUM_PART_SUMS {
            for q in 0..NUM_PART_SUMS {
                if 2 * p * (16 - 2 * q) + (16 - 2 * p) * 2 * q == sum_a0 as usize {
                    for r in 0..NUM_PART_SUMS {
                        for s in 0..NUM_PART_SUMS {
                            if 2 * r * (16 - 2 * s) + (16 - 2 * r) * 2 * s == sum_a8 as usize {
                                total += self.estimated_num_states_part_sum(first_byte, p, r, ODD)
                                    as u64
                                    * self.estimated_num_states_part_sum(first_byte, q, s, EVEN)
                                        as u64;
                            }
                        }
                    }
                }
            }
        }
        total
    }

    fn update_p_k(&mut self) {
        if self.stage & CHECK_2ND_BYTES == 0 {
            return;
        }
        let sum_a0 = SUMS[self.first_byte_sum_idx];
        let mut total_count = 0u64;
        for sum_a8_idx in 0..NUM_SUMS {
            total_count += self.estimated_num_states_coarse(sum_a0, SUMS[sum_a8_idx]);
        }
        for sum_a8_idx in 0..NUM_SUMS {
            let f = self.estimated_num_states_coarse(sum_a0, SUMS[sum_a8_idx]);
            self.my_p_k[sum_a8_idx] = if total_count == 0 {
                0.0
            } else {
                f as f32 / total_count as f32
            };
        }
    }

    fn p_hypergeometric(i_k: usize, n: u16, k: u16) -> f64 {
        const N: i32 = 256;
        let k_big = SUMS[i_k] as i32;
        let n = n as i32;
        let k = k as i32;
        if n - k > N - k_big || k > k_big {
            return 0.0;
        }
        if k == 0 {
            let mut log_result = 0.0f64;
            for i in (N - k_big - n + 1)..=(N - k_big) {
                if i > 0 {
                    log_result += (i as f64).ln();
                }
            }
            for i in (N - n + 1)..=N {
                if i > 0 {
                    log_result -= (i as f64).ln();
                }
            }
            return log_result.exp();
        }
        if n - k == N - k_big {
            let mut log_result = 0.0f64;
            for i in (k + 1)..=n {
                if i > 0 {
                    log_result += (i as f64).ln();
                }
            }
            for i in (k_big + 1)..=N {
                if i > 0 {
                    log_result -= (i as f64).ln();
                }
            }
            return log_result.exp();
        }
        Self::p_hypergeometric(i_k, n as u16, (k - 1) as u16)
            * (k_big - k + 1) as f64
            * (n - k + 1) as f64
            / (k as f64 * (N - k_big - n + k) as f64)
    }

    fn sum_probability(&self, i_k: usize, n: u16, k: u16) -> f32 {
        if k > SUMS[i_k] {
            return 0.0;
        }
        let p_t_when_s = Self::p_hypergeometric(i_k, n, k);
        let p_s = self.my_p_k[i_k] as f64;
        let mut p_t = 0.0f64;
        for i in 0..NUM_SUMS {
            p_t += self.my_p_k[i] as f64 * Self::p_hypergeometric(i, n, k);
        }
        if p_t == 0.0 {
            0.0
        } else {
            (p_t_when_s * p_s / p_t) as f32
        }
    }

    fn estimate_sum_a8(&mut self) {
        if self.first_byte_num == 256 {
            for i in 0..256usize {
                if self.nonces[i].sum_a8_guess_dirty {
                    for j in 0..NUM_SUMS {
                        let idx = self.nonces[i].sum_a8_guess[j].sum_a8_idx as usize;
                        let prob =
                            self.sum_probability(idx, self.nonces[i].num, self.nonces[i].sum);
                        self.nonces[i].sum_a8_guess[j].prob = prob;
                    }
                    self.nonces[i].sum_a8_guess.sort_by(|a, b| {
                        b.prob
                            .partial_cmp(&a.prob)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    });
                    self.nonces[i].sum_a8_guess_dirty = false;
                }
            }
        }
    }

    fn update_nonce_data(&mut self, tables: &LoadedTables) -> Result<(), HardnestedError> {
        let idx = SUMS
            .iter()
            .position(|&s| s == self.first_byte_sum_raw)
            .ok_or_else(|| {
                HardnestedError::Unsupported(format!(
                    "no match for First_Byte_Sum {} (is the card a genuine MFC Ev1?)",
                    self.first_byte_sum_raw
                ))
            })?;
        self.first_byte_sum_idx = idx;
        self.stage |= CHECK_2ND_BYTES;
        self.check_for_bitflip_properties(tables);
        self.update_allbitflips_array();
        self.update_sum_bitarrays(EVEN);
        self.update_sum_bitarrays(ODD);
        self.update_p_k();
        self.estimate_sum_a8();
        Ok(())
    }

    fn check_smallest_bitflip_bitarrays(&mut self) -> f32 {
        let mut smallest: u64 = 1u64 << 48;
        for i in 0..256usize {
            let num_odd = self.nonces[i].num_states_bitarray[ODD] as u64;
            let num_even = self.nonces[i].num_states_bitarray[EVEN] as u64;
            if num_odd * num_even < smallest {
                smallest = num_odd * num_even;
                self.best_first_byte_smallest = i as u8;
            }
        }
        smallest as f32 / 2.0
    }

    fn update_expected_brute_force(&mut self, best_byte: u8) {
        let nonce = &mut self.nonces[best_byte as usize];
        let mut total_prob = 0.0f32;
        for g in &nonce.sum_a8_guess {
            total_prob += g.prob;
        }
        for g in &mut nonce.sum_a8_guess {
            g.prob /= total_prob;
        }
        let mut prob_all_failed = 1.0f32;
        nonce.expected_num_brute_force = 0.0;
        for g in &nonce.sum_a8_guess {
            nonce.expected_num_brute_force += g.prob * g.num_states as f32 / 2.0;
            prob_all_failed -= g.prob;
            nonce.expected_num_brute_force += prob_all_failed * g.num_states as f32 / 2.0;
        }
    }

    fn sort_best_first_bytes(&mut self) -> f32 {
        let sum_a0 = SUMS[self.first_byte_sum_idx];
        for i in 0..256usize {
            self.best_first_bytes[i] = i as u8;
            let mut prob_all_failed = 1.0f32;
            let mut expected = 0.0f32;
            for j in 0..NUM_SUMS {
                let idx = self.nonces[i].sum_a8_guess[j].sum_a8_idx;
                let num_states = self.estimated_num_states_coarse(sum_a0, SUMS[idx as usize]);
                self.nonces[i].sum_a8_guess[j].num_states = num_states;
                let prob = self.nonces[i].sum_a8_guess[j].prob;
                expected += prob * num_states as f32 / 2.0;
                prob_all_failed -= prob;
                expected += prob_all_failed * num_states as f32 / 2.0;
            }
            self.nonces[i].expected_num_brute_force = expected;
        }

        let mut order: Vec<u8> = (0..256).map(|i| i as u8).collect();
        order.sort_by(|&a, &b| {
            self.nonces[a as usize]
                .expected_num_brute_force
                .partial_cmp(&self.nonces[b as usize].expected_num_brute_force)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        self.best_first_bytes = order.try_into().unwrap();

        for i in 0..1usize {
            let first_byte = self.best_first_bytes[i];
            for j in 0..NUM_SUMS {
                if self.nonces[first_byte as usize].sum_a8_guess[j].prob > 0.05 {
                    let idx = self.nonces[first_byte as usize].sum_a8_guess[j].sum_a8_idx as usize;
                    let n = self.estimated_num_states(first_byte, sum_a0, SUMS[idx]);
                    self.nonces[first_byte as usize].sum_a8_guess[j].num_states = n;
                }
            }
            let mut prob_all_failed = 1.0f32;
            let mut expected = 0.0f32;
            for j in 0..NUM_SUMS {
                let g = self.nonces[first_byte as usize].sum_a8_guess[j];
                expected += g.prob * g.num_states as f32 / 2.0;
                prob_all_failed -= g.prob;
                expected += prob_all_failed * g.num_states as f32 / 2.0;
            }
            self.nonces[first_byte as usize].expected_num_brute_force = expected;
        }

        let mut least = (1u64 << 48) as f32;
        let mut best_byte = 0usize;
        for i in 0..10usize {
            let first_byte = self.best_first_bytes[i];
            if self.nonces[first_byte as usize].expected_num_brute_force < least {
                least = self.nonces[first_byte as usize].expected_num_brute_force;
                best_byte = i;
            }
        }
        if best_byte != 0 {
            self.best_first_bytes.swap(0, best_byte);
        }
        self.nonces[self.best_first_bytes[0] as usize].expected_num_brute_force
    }

    fn update_reduction_rate(&mut self, last: f32, init: bool) -> f32 {
        let big = (1u64 << 48) as f32;
        for i in 0..3 {
            if init {
                self.red_queue[i] = big;
            } else {
                self.red_queue[i] = self.red_queue[i + 1];
            }
        }
        if init {
            self.red_queue[3] = big;
        } else {
            self.red_queue[3] = last;
        }
        let avg_x = 1.5f32;
        let avg_y: f32 = self.red_queue.iter().sum::<f32>() / 4.0;
        let mut dev_xy = 0.0f32;
        let mut dev_x2 = 0.0f32;
        for i in 0..4usize {
            dev_xy += (i as f32 - avg_x) * (self.red_queue[i] - avg_y);
            dev_x2 += (i as f32 - avg_x) * (i as f32 - avg_x);
        }
        -dev_xy / dev_x2
    }

    fn shrink_key_space(&mut self) -> f32 {
        let bf1 = self.check_smallest_bitflip_bitarrays();
        let bf2 = if self.stage & CHECK_2ND_BYTES != 0 {
            self.sort_best_first_bytes()
        } else {
            (1u64 << 47) as f32
        };
        let bf = bf1.min(bf2);
        let reduction_rate = self.update_reduction_rate(bf, false);
        if (self.stage & CHECK_2ND_BYTES != 0)
            && reduction_rate >= 0.0
            && (reduction_rate < self.brute_force_per_second * self.sample_period / 1000.0
                || bf < 0xf00000 as f32)
        {
            // acquisition would stop here
        }
        bf
    }

    fn all_bitflips_match(&self, byte: u8, state: u32, odd_even: usize) -> bool {
        let masks: [[u32; 8]; 2] = [
            [
                0x00fffff0, 0x00fffff8, 0x00fffff8, 0x00fffffc, 0x00fffffc, 0x00fffffe, 0x00fffffe,
                0x00ffffff,
            ],
            [
                0x00fffff0, 0x00fffff0, 0x00fffff8, 0x00fffff8, 0x00fffffc, 0x00fffffc, 0x00fffffe,
                0x00fffffe,
            ],
        ];
        for i in 1..256u16 {
            let bytes_diff = reverse_u8(i as u8);
            let byte2 = byte ^ bytes_diff;
            let num_common = bytes_diff.trailing_zeros();
            let mask = masks[odd_even][num_common as usize];
            let mut found_match = false;
            let remaining_max = (!mask) & 0xff;
            for remaining_bits in 0..=remaining_max {
                let candidate = (state & mask) | remaining_bits;
                if remaining_bits_match(num_common as u8, bytes_diff, state, candidate, odd_even)
                    && self.nonces[byte2 as usize].states_bitarray[odd_even].test(candidate)
                {
                    found_match = true;
                    break;
                }
            }
            if !found_match {
                return false;
            }
        }
        true
    }

    fn bitarray_to_list(&self, byte: u8, bitarray: &[u32], odd_even: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut state = next_state(bitarray, u32::MAX);
        while state < STATES_24 {
            if self.all_bitflips_match(byte, state, odd_even) {
                out.push(state);
            }
            state = next_state(bitarray, state);
        }
        out
    }

    fn build_state_list(&self, byte: u8, p: usize, r: usize, oe: usize) -> Vec<u32> {
        let mut bits = BitArray::new_clear();
        let a0 = &self.part_sum_a0[oe][p].0;
        let a8 = &self.part_sum_a8[oe][r].0;
        let nf = &self.nonces[byte as usize].states_bitarray[oe].0;
        bits.assign_and3(a0, a8, nf);
        self.bitarray_to_list(byte, &bits.0, oe)
    }

    fn generate_candidates(&self, sum_a0_idx: usize, sum_a8_idx: usize) -> Vec<StateList> {
        let sum_a0 = SUMS[sum_a0_idx];
        let sum_a8 = SUMS[sum_a8_idx];
        let mut odd_keys: Vec<(usize, usize)> = Vec::new();
        let mut even_keys: Vec<(usize, usize)> = Vec::new();
        for p in 0..NUM_PART_SUMS {
            for q in 0..NUM_PART_SUMS {
                if 2 * p * (16 - 2 * q) + (16 - 2 * p) * 2 * q == sum_a0 as usize {
                    for r in 0..NUM_PART_SUMS {
                        for s in 0..NUM_PART_SUMS {
                            if 2 * r * (16 - 2 * s) + (16 - 2 * r) * 2 * s == sum_a8 as usize {
                                if !odd_keys.contains(&(p, r)) {
                                    odd_keys.push((p, r));
                                }
                                if !even_keys.contains(&(q, s)) {
                                    even_keys.push((q, s));
                                }
                            }
                        }
                    }
                }
            }
        }
        let best_byte = self.best_first_bytes[0];
        let odd_lists: Vec<std::sync::Arc<Vec<u32>>> = odd_keys
            .par_iter()
            .map(|&(p, r)| std::sync::Arc::new(self.build_state_list(best_byte, p, r, ODD)))
            .collect();
        let even_lists: Vec<std::sync::Arc<Vec<u32>>> = even_keys
            .par_iter()
            .map(|&(q, s)| std::sync::Arc::new(self.build_state_list(best_byte, q, s, EVEN)))
            .collect();

        let mut candidates = Vec::new();
        for p in 0..NUM_PART_SUMS {
            for q in 0..NUM_PART_SUMS {
                if 2 * p * (16 - 2 * q) + (16 - 2 * p) * 2 * q != sum_a0 as usize {
                    continue;
                }
                for r in 0..NUM_PART_SUMS {
                    for s in 0..NUM_PART_SUMS {
                        if 2 * r * (16 - 2 * s) + (16 - 2 * r) * 2 * s != sum_a8 as usize {
                            continue;
                        }
                        let oi = odd_keys.iter().position(|&k| k == (p, r)).unwrap();
                        let ei = even_keys.iter().position(|&k| k == (q, s)).unwrap();
                        if !odd_lists[oi].is_empty() && !even_lists[ei].is_empty() {
                            candidates.push(StateList {
                                odd: odd_lists[oi].clone(),
                                even: even_lists[ei].clone(),
                            });
                        }
                    }
                }
            }
        }
        candidates
    }

    fn add_bitflip_candidates(&self, byte: u8) -> Vec<StateList> {
        let odd = self.bitarray_to_list(
            byte,
            &self.nonces[byte as usize].states_bitarray[ODD].0,
            ODD,
        );
        let even = self.bitarray_to_list(
            byte,
            &self.nonces[byte as usize].states_bitarray[EVEN].0,
            EVEN,
        );
        vec![StateList::new(odd, even)]
    }

    fn pre_xor_nonces(&mut self) {
        let cuid = self.cuid;
        let p0 = (oddparity8((cuid & 0xff) as u8) & 1) as u8;
        let p1 = (oddparity8(((cuid >> 8) & 0xff) as u8) & 1) as u8;
        let p2 = (oddparity8(((cuid >> 16) & 0xff) as u8) & 1) as u8;
        let p3 = (oddparity8(((cuid >> 24) & 0xff) as u8) & 1) as u8;
        let par_mask = p0 | (p1 << 1) | (p2 << 2) | (p3 << 3);
        for bucket in &mut self.nonces {
            for e in &mut bucket.entries {
                e.nonce_enc ^= cuid;
                e.par_enc ^= par_mask;
            }
        }
    }

    fn crack_inner(
        &mut self,
        tables: &LoadedTables,
        known_key: Option<u64>,
    ) -> Result<Option<Crypto1Key>, HardnestedError> {
        if self.first_byte_num == 0 {
            return Err(HardnestedError::InvalidFormat("no nonces".into()));
        }
        self.update_nonce_data(tables)?;
        self.shrink_key_space();

        if let Some(key) = known_key {
            let mut pcs = crypto1_create(key);
            let first_byte = self.best_first_bytes[0];
            crypto1_byte(
                &mut pcs,
                ((self.cuid >> 24) ^ first_byte as u32) as u8,
                true,
            );
            let state_odd = pcs.odd & 0x00ff_ffff;
            let state_even = pcs.even & 0x00ff_ffff;
            assert!(
                self.nonces[first_byte as usize].states_bitarray[ODD].test(state_odd),
                "known key odd state eliminated from first-byte bitset"
            );
            assert!(
                self.nonces[first_byte as usize].states_bitarray[EVEN].test(state_even),
                "known key even state eliminated from first-byte bitset"
            );
            assert!(
                self.all_bitflips[ODD].test(state_odd),
                "known key odd state eliminated from all_bitflips"
            );
            assert!(
                self.all_bitflips[EVEN].test(state_even),
                "known key even state eliminated from all_bitflips"
            );
        }

        let mut key_found = None;
        let num_odd = self.nonces[self.best_first_byte_smallest as usize].num_states_bitarray[ODD];
        let num_even =
            self.nonces[self.best_first_byte_smallest as usize].num_states_bitarray[EVEN];
        let expected1 = (num_odd as u64 * num_even as u64) as f32 / 2.0;
        let expected2 = self.nonces[self.best_first_bytes[0] as usize].expected_num_brute_force;

        if expected1 < expected2 {
            let byte = self.best_first_byte_smallest;
            let candidates = self.add_bitflip_candidates(byte);
            self.best_first_bytes[0] = byte;
            self.pre_xor_nonces();
            if let Some(k) =
                brute_force(self.cuid, &self.nonces, &self.best_first_bytes, &candidates)
            {
                key_found = Some(Crypto1Key::from_u64(k));
            }
        } else {
            self.pre_xor_nonces();
            for j in 0..NUM_SUMS {
                let sum_a8_idx = self.nonces[self.best_first_bytes[0] as usize].sum_a8_guess[j]
                    .sum_a8_idx as usize;
                let candidates = self.generate_candidates(self.first_byte_sum_idx, sum_a8_idx);
                if let Some(k) =
                    brute_force(self.cuid, &self.nonces, &self.best_first_bytes, &candidates)
                {
                    key_found = Some(Crypto1Key::from_u64(k));
                    break;
                }
                self.nonces[self.best_first_bytes[0] as usize].sum_a8_guess[j].prob = 0.0;
                self.nonces[self.best_first_bytes[0] as usize].sum_a8_guess[j].num_states = 0;
                let b = self.best_first_bytes[0];
                self.update_expected_brute_force(b);
            }
        }
        Ok(key_found)
    }
}

/// Recover a key from raw encrypted nonces (`nonce_enc`, 4-bit `par_enc`).
pub fn recover_from_nonces(
    cuid: u32,
    nonces: &[HardnestedNonce],
) -> Result<Option<Crypto1Key>, HardnestedError> {
    let tables = load_tables();
    let mut solver = Solver::new(cuid);
    solver.load_nonces(nonces)?;
    solver.crack_inner(&tables, None)
}

/// Recover a key from a PM3 hardnested nonce file.
pub fn recover_from_file(path: impl AsRef<Path>) -> Result<Option<Crypto1Key>, HardnestedError> {
    let nf = read_nonce_file(path)?;
    recover_from_nonces(nf.cuid, &nf.nonces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto1::{crypto1_byte, crypto1_create, filter, oddparity8};

    fn simulate_nonce(cuid: u32, key: u64, nt: u32) -> (u32, u8) {
        let mut s = crypto1_create(key);
        let mut par_enc = 0u8;
        let mut nt_enc = 0u32;
        for byte_pos in (0..4).rev() {
            let nt_byte_dec = ((nt >> (8 * byte_pos)) & 0xff) as u8;
            let cuid_byte = ((cuid >> (8 * byte_pos)) & 0xff) as u8;
            let ks = crypto1_byte(&mut s, nt_byte_dec ^ cuid_byte, false);
            let nt_byte_enc = ks ^ nt_byte_dec;
            nt_enc = (nt_enc << 8) | nt_byte_enc as u32;
            let ks_par = filter(s.odd);
            let par = ks_par ^ oddparity8(nt_byte_dec);
            par_enc = (par_enc << 1) | par;
        }
        (nt_enc, par_enc)
    }

    fn make_nonces(cuid: u32, key: u64, target_per_byte: usize) -> Vec<HardnestedNonce> {
        let mut state = 0x1234_5678u32;
        let mut seen = vec![std::collections::HashSet::new(); 256];
        let mut nonces = Vec::new();
        let mut have = 0usize;
        while have < 256 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let nt = state ^ state.rotate_left(13);
            let (ne, pe) = simulate_nonce(cuid, key, nt);
            let first = (ne >> 24) as usize;
            let second = (ne >> 16) & 0xff;
            if seen[first].insert(second as u16) {
                nonces.push(HardnestedNonce {
                    nonce_enc: ne,
                    par_enc: pe,
                });
            }
            have = seen.iter().filter(|s| s.len() >= target_per_byte).count();
        }
        nonces
    }

    #[test]
    fn nonce_file_format_parses() {
        let mut data = Vec::new();
        data.extend_from_slice(&0x2b53_6563u32.to_be_bytes());
        data.push(0x05);
        data.push(0x01);
        data.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        data.extend_from_slice(&0x5566_7788u32.to_be_bytes());
        data.push(0xa5);
        let p =
            std::env::temp_dir().join(format!("revgp_hardnested_test_{}.bin", std::process::id()));
        std::fs::write(&p, data).unwrap();
        let nf = read_nonce_file(&p).unwrap();
        let _ = std::fs::remove_file(&p);
        assert_eq!(nf.cuid, 0x2b53_6563);
        assert_eq!(nf.block, 5);
        assert_eq!(nf.key_type, 1);
        assert_eq!(nf.nonces.len(), 2);
        assert_eq!(
            nf.nonces[0],
            HardnestedNonce {
                nonce_enc: 0x1122_3344,
                par_enc: 0x0a
            }
        );
        assert_eq!(
            nf.nonces[1],
            HardnestedNonce {
                nonce_enc: 0x5566_7788,
                par_enc: 0x05
            }
        );
    }

    #[test]
    #[ignore = "heavy: run with cargo test --release -- --ignored"]
    fn synthetic_nonce_state_survives_filters() {
        let cuid = 0x2b53_6563u32;
        let key = 0xa0a1_a2a3_a4a3u64 & 0xffff_ffff_ffff;
        let nonces = make_nonces(cuid, key, 4);
        let tables = load_tables();
        assert_eq!(tables.effective[0].len() + tables.effective[1].len(), 241);
        assert_eq!(tables.all_effective.len(), 239);
        let mut solver = Solver::new(cuid);
        solver.load_nonces(&nonces).unwrap();
        // Only run the filter all the way up to the candidate lists. Passing
        // the known key makes crack_inner assert the state was not eliminated.
        let res = solver.crack_inner(&tables, Some(key)).unwrap();
        assert_eq!(res.map(|k| k.to_u64()), Some(key));
    }
}
