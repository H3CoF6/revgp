//! LFSR state recovery from 32 bits of Crypto1 keystream.
//!
//! Port of the classic `lfsr_recovery32` recovery algorithm (crapto1):
//! split the keystream into odd/even LFSR streams, extend candidate tables
//! with each keystream bit, then intersect the two tables by their
//! contribution byte (upper byte of each entry) while recursively recovering
//! the remaining bits.
//!
//! For performance the table extensions and bucket intersections reuse
//! scratch buffers instead of reallocating at every recursion level.

use rayon::prelude::*;

use crate::crypto1::{
    Crypto1State, LF_POLY_EVEN, LF_POLY_ODD, filter_pair, filter_word_cached, spread2,
};

/// Lists shorter than this use the merge-based intersection.
const SMALL_INTERSECT: usize = 64;
/// Maximum number of states expanded per chunk in `single_build`.
const DUAL_CHUNK: usize = 4096;

#[inline(always)]
fn parity(x: u32) -> u32 {
    x.count_ones() & 1
}

#[inline(always)]
fn bebit(x: u32, n: u32) -> u32 {
    (x >> (n ^ 24)) & 1
}

/// Extend the active table `src[..n]` by one keystream bit into `dst`.
///
/// Returns the number of resulting entries. The two children of an entry
/// differ only in bit 0, so one parity pair derives both children from the
/// base value, keeping the inner loop branch-free.
fn extend_table_fast(
    src: &[u32],
    dst: &mut [u32],
    bit: u32,
    mask1: u32,
    mask2: u32,
    input: u32,
) -> usize {
    let input = input << 24;
    let d1 = mask1 & 1;
    let d2 = mask2 & 1;
    let bit_inv = (bit.wrapping_sub(1)) & 3;
    let mut cnt = 0usize;
    for &s in src {
        let v = s << 1;
        let m = filter_pair(v) ^ bit_inv;
        let top = (v >> 25) << 2;
        let low = v & 0xffffff;
        let p = parity(v & mask1);
        let q = parity(v & mask2);
        dst[cnt] = (((top | (p << 1) | q) << 24) | low) ^ input;
        cnt += (m & 1) as usize;
        dst[cnt] = (((top | ((p ^ d1) << 1) | (q ^ d2)) << 24) | (low | 1)) ^ input;
        cnt += (m >> 1) as usize;
    }
    cnt
}

/// Simple table extension used for the first few keystream bits.
#[inline(always)]
fn update_contribution(item: &mut u32, mask1: u32, mask2: u32) {
    let mut p = *item >> 25;
    p = (p << 1) | parity(*item & mask1);
    p = (p << 1) | parity(*item & mask2);
    *item = (p << 24) | (*item & 0xffffff);
}

/// 2-bit mask of the states `v`, `v | 1` (with `v` even) giving keystream bit
/// `k`.
#[inline(always)]
fn single_children(v: u32, k: u32) -> u32 {
    filter_pair(v) ^ (k.wrapping_sub(1) & 3)
}

struct SingleCtx<'a> {
    /// Keystream bits in time order (`kb[i]` is bit time `i`).
    kb: &'a [u8; 18],
    /// Byte-swapped input word shifted left by one.
    input: u32,
}

/// Extend `src` through keystream bit times `t, t + 2, ...` up to time 17,
/// appending survivors to `out`.
fn single_expand(ctx: &SingleCtx<'_>, src: &[u32], t: usize, out: &mut Vec<u32>) {
    if t > 17 {
        out.extend_from_slice(src);
        return;
    }
    if src.len() * 2 > DUAL_CHUNK {
        let mid = src.len() / 2;
        single_expand(ctx, &src[..mid], t, out);
        single_expand(ctx, &src[mid..], t, out);
        return;
    }
    let mut dst = [0u32; DUAL_CHUNK];
    let mut cnt = 0usize;
    let k = ctx.kb[t] as u32;
    let contrib = t >= 10;
    let mask1 = if t & 1 != 0 {
        (LF_POLY_EVEN << 1) | 1
    } else {
        LF_POLY_ODD
    };
    let mask2 = if t & 1 != 0 {
        LF_POLY_ODD << 1
    } else {
        (LF_POLY_EVEN << 1) | 1
    };
    let input = if !contrib || (t & 1) != 0 {
        0
    } else {
        ((ctx.input >> (t - 8)) & 3) << 24
    };
    for &s in src {
        let v = s << 1;
        let m = single_children(v, k);
        let mut w0 = v;
        let mut w1 = v | 1;
        if contrib {
            update_contribution(&mut w0, mask1, mask2);
            update_contribution(&mut w1, mask1, mask2);
            w0 ^= input;
            w1 ^= input;
        }
        dst[cnt] = w0;
        cnt += (m & 1) as usize;
        dst[cnt] = w1;
        cnt += (m >> 1) as usize;
    }
    if cnt > 0 {
        single_expand(ctx, &dst[..cnt], t + 2, out);
    }
}

/// Build all states generating keystream bit times `t..17` for `x` in
/// `x0..x1`, where `t` is the starting time for this (odd or even) stream.
///
/// The first two bits (`t` and `t + 2`) are processed 64 states per word with
/// bit masks; the remaining bits are expanded per state.
fn single_build_range(kb: &[u8; 18], t: usize, input: u32, x0: u32, x1: u32) -> Vec<u32> {
    let ctx = SingleCtx { kb, input };
    let inv0 = if kb[t] != 0 { 0u64 } else { !0u64 };
    let inv1 = if kb[t + 2] != 0 { 0u64 } else { !0u64 };
    let mut out = Vec::with_capacity(1 << 16);
    let mut buf: Vec<u32> = Vec::with_capacity(DUAL_CHUNK);
    for x in x0..x1 {
        let v = filter_word_cached(x) ^ inv0;
        if v == 0 {
            continue;
        }
        let base = (x << 1) & 0x3fff;
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        let mut m = [0u64; 2];
        if lo != 0 {
            m[0] = spread2(lo) & (filter_word_cached(base) ^ inv1);
        }
        if hi != 0 {
            m[1] = spread2(hi) & (filter_word_cached(base + 1) ^ inv1);
        }
        for (u, mu) in m.iter().enumerate() {
            let mut bits = *mu;
            while bits != 0 {
                let j = bits.trailing_zeros();
                buf.push((x << 7) | ((u as u32) << 6) | j);
                bits &= bits - 1;
            }
        }
        if buf.len() > DUAL_CHUNK - 128 {
            single_expand(&ctx, &buf, t + 4, &mut out);
            buf.clear();
        }
    }
    if !buf.is_empty() {
        single_expand(&ctx, &buf, t + 4, &mut out);
    }
    out
}

/// Build all states generating keystream bit times `t..17`, split into
/// parallel chunks by `x` range and concatenated.
fn single_build(kb: &[u8; 18], t: usize, input: u32) -> Vec<u32> {
    const CHUNKS: u32 = 16;
    const STEP: u32 = (1 << 14) / CHUNKS;
    let per_chunk: Vec<Vec<u32>> = (0..CHUNKS)
        .into_par_iter()
        .map(|c| single_build_range(kb, t, input, c * STEP, (c + 1) * STEP))
        .collect();
    let total: usize = per_chunk.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for chunk in per_chunk {
        out.extend_from_slice(&chunk);
    }
    out
}

/// Bucket descriptors produced by [`counting_sort_intersect`].
#[derive(Clone, Copy, Default)]
struct Bucket {
    /// Start offset of the bucket in the even and odd lists.
    e_start: usize,
    e_len: usize,
    o_start: usize,
    o_len: usize,
}

/// Insertion sort by contribution byte (upper byte of each entry).
fn sort_small_msb(a: &mut [u32]) {
    for i in 1..a.len() {
        let v = a[i];
        let k = v >> 24;
        let mut j = i;
        while j > 0 && (a[j - 1] >> 24) > k {
            a[j] = a[j - 1];
            j -= 1;
        }
        a[j] = v;
    }
}

/// Small-list intersection without the 256-bucket sweep: insertion sort each
/// list by contribution byte and merge the common runs.
fn small_intersect(e: &mut [u32], o: &mut [u32], out: &mut Vec<Bucket>) -> usize {
    out.clear();
    sort_small_msb(e);
    sort_small_msb(o);
    let mut i = 0usize;
    let mut j = 0usize;
    let ne = e.len();
    let no = o.len();
    let mut nb = 0usize;
    while i < ne && j < no {
        let be = e[i] >> 24;
        let bo = o[j] >> 24;
        if be < bo {
            while i < ne && (e[i] >> 24) == be {
                i += 1;
            }
            continue;
        }
        if bo < be {
            while j < no && (o[j] >> 24) == bo {
                j += 1;
            }
            continue;
        }
        let i0 = i;
        let j0 = j;
        while i < ne && (e[i] >> 24) == be {
            i += 1;
        }
        while j < no && (o[j] >> 24) == bo {
            j += 1;
        }
        out.push(Bucket {
            e_start: i0,
            e_len: i - i0,
            o_start: j0,
            o_len: j - j0,
        });
        nb += 1;
    }
    nb
}

/// Stable counting sort and intersection of `e` and `o` by contribution byte.
///
/// Both slices are reordered in place so matching buckets are contiguous at
/// the front. Intersecting bucket descriptors are written into `out` (which
/// must hold at least 256 entries); returns the number of buckets.
fn counting_sort_intersect(
    e: &mut [u32],
    o: &mut [u32],
    tmp_e: &mut [u32],
    tmp_o: &mut [u32],
    out: &mut Vec<Bucket>,
) -> usize {
    out.clear();
    let mut cnt_e = [0usize; 256];
    let mut cnt_o = [0usize; 256];
    for &v in e.iter() {
        cnt_e[(v >> 24) as usize] += 1;
    }
    for &v in o.iter() {
        cnt_o[(v >> 24) as usize] += 1;
    }

    let mut nb = 0usize;
    let mut off_e = [usize::MAX; 256];
    let mut off_o = [usize::MAX; 256];
    let mut n_e = 0usize;
    let mut n_o = 0usize;
    for j in 0..256 {
        if cnt_e[j] != 0 && cnt_o[j] != 0 {
            out.push(Bucket {
                e_start: n_e,
                e_len: cnt_e[j],
                o_start: n_o,
                o_len: cnt_o[j],
            });
            nb += 1;
            off_e[j] = n_e;
            n_e += cnt_e[j];
            off_o[j] = n_o;
            n_o += cnt_o[j];
        }
    }
    if nb == 0 {
        return 0;
    }

    for &v in e.iter() {
        let idx = (v >> 24) as usize;
        let dst = off_e[idx];
        if dst != usize::MAX {
            tmp_e[dst] = v;
            off_e[idx] = dst + 1;
        }
    }
    e[..n_e].copy_from_slice(&tmp_e[..n_e]);

    for &v in o.iter() {
        let idx = (v >> 24) as usize;
        let dst = off_o[idx];
        if dst != usize::MAX {
            tmp_o[dst] = v;
            off_o[idx] = dst + 1;
        }
    }
    o[..n_o].copy_from_slice(&tmp_o[..n_o]);

    nb
}

/// Reusable buffers for one recovery run.
struct Ctx {
    states: Vec<Crypto1State>,
    scratch_o: Vec<u32>,
    scratch_e: Vec<u32>,
    tmp_e: Vec<u32>,
    tmp_o: Vec<u32>,
    /// Per-depth bucket descriptors so recursion never allocates.
    bucket_lists: Vec<Vec<Bucket>>,
}

impl Ctx {
    fn with_capacity(cap: usize) -> Self {
        Self {
            states: Vec::with_capacity(cap),
            scratch_o: vec![0u32; 64],
            scratch_e: vec![0u32; 64],
            tmp_e: vec![0u32; 64],
            tmp_o: vec![0u32; 64],
            bucket_lists: (0..16).map(|_| Vec::with_capacity(256)).collect(),
        }
    }

    /// Recursively narrow the odd/even candidate tables 4 keystream bits at a
    /// time. `o_tbl` and `e_tbl` hold the active entries at
    /// `o_head..o_head+o_len` and `e_head..e_head+e_len`; the vectors are
    /// grown as needed so ping-pong extension can write at the same offset.
    #[allow(clippy::too_many_arguments)]
    fn recover(
        &mut self,
        o_tbl: &mut Vec<u32>,
        o_head: usize,
        o_len: usize,
        mut oks: u32,
        e_tbl: &mut Vec<u32>,
        e_head: usize,
        e_len: usize,
        mut eks: u32,
        mut rem: i32,
        mut input: u32,
        depth: usize,
    ) {
        if rem == -1 {
            for &even_val in &e_tbl[e_head..e_head + e_len] {
                let even_bits =
                    (even_val << 1) ^ parity(even_val & LF_POLY_EVEN) ^ ((input & 4) != 0) as u32;
                for &odd_val in &o_tbl[o_head..o_head + o_len] {
                    self.states.push(Crypto1State {
                        odd: even_bits ^ parity(odd_val & LF_POLY_ODD),
                        even: odd_val,
                    });
                }
            }
            return;
        }

        let mut o_len = o_len;
        let mut e_len = e_len;
        let mut i = 0;
        // Ping-pong between the table at `head` and the scratch buffers; the
        // odd/even vectors are grown in place so a final copy is unnecessary.
        let mut o_in_tbl = true;
        let mut e_in_tbl = true;
        while i < 4 && rem > 0 {
            rem -= 1;
            i += 1;
            oks >>= 1;
            eks >>= 1;
            input >>= 2;

            let need_o = o_len * 2;
            if self.scratch_o.len() < need_o {
                self.scratch_o.resize(need_o, 0);
            }
            let n_o = if o_in_tbl {
                extend_table_fast(
                    &o_tbl[o_head..o_head + o_len],
                    &mut self.scratch_o[..need_o],
                    oks & 1,
                    (LF_POLY_EVEN << 1) | 1,
                    LF_POLY_ODD << 1,
                    0,
                )
            } else {
                if o_tbl.len() < o_head + need_o {
                    o_tbl.resize(o_head + need_o, 0);
                }
                extend_table_fast(
                    &self.scratch_o[..o_len],
                    &mut o_tbl[o_head..o_head + need_o],
                    oks & 1,
                    (LF_POLY_EVEN << 1) | 1,
                    LF_POLY_ODD << 1,
                    0,
                )
            };
            o_in_tbl = !o_in_tbl;
            o_len = n_o;
            if o_len == 0 {
                return;
            }

            let need_e = e_len * 2;
            if self.scratch_e.len() < need_e {
                self.scratch_e.resize(need_e, 0);
            }
            let n_e = if e_in_tbl {
                extend_table_fast(
                    &e_tbl[e_head..e_head + e_len],
                    &mut self.scratch_e[..need_e],
                    eks & 1,
                    LF_POLY_ODD,
                    (LF_POLY_EVEN << 1) | 1,
                    input & 3,
                )
            } else {
                if e_tbl.len() < e_head + need_e {
                    e_tbl.resize(e_head + need_e, 0);
                }
                extend_table_fast(
                    &self.scratch_e[..e_len],
                    &mut e_tbl[e_head..e_head + need_e],
                    eks & 1,
                    LF_POLY_ODD,
                    (LF_POLY_EVEN << 1) | 1,
                    input & 3,
                )
            };
            e_in_tbl = !e_in_tbl;
            e_len = n_e;
            if e_len == 0 {
                return;
            }
        }
        // After the loop the entries live in the table when `o_in_tbl` is
        // true (it flips on every extension), otherwise in the scratch.
        if !o_in_tbl {
            if o_tbl.len() < o_head + o_len {
                o_tbl.resize(o_head + o_len, 0);
            }
            o_tbl[o_head..o_head + o_len].copy_from_slice(&self.scratch_o[..o_len]);
        }
        if !e_in_tbl {
            if e_tbl.len() < e_head + e_len {
                e_tbl.resize(e_head + e_len, 0);
            }
            e_tbl[e_head..e_head + e_len].copy_from_slice(&self.scratch_e[..e_len]);
        }

        // The reference loop decrements `rem` once more on exit; a zero here
        // means the next level emits the remaining states.
        if rem == 0 {
            rem = -1;
        }
        if o_len == 0 || e_len == 0 {
            return;
        }

        if self.tmp_e.len() < e_len {
            self.tmp_e.resize(e_len, 0);
        }
        if self.tmp_o.len() < o_len {
            self.tmp_o.resize(o_len, 0);
        }
        // Build this depth's bucket descriptors in a reused buffer; copy
        // each descriptor out before recursing so `self` can be borrowed.
        let (e_slice, o_slice) = (
            &mut e_tbl[e_head..e_head + e_len],
            &mut o_tbl[o_head..o_head + o_len],
        );
        let (tmp_e, tmp_o) = (&mut self.tmp_e[..e_len], &mut self.tmp_o[..o_len]);
        let buckets = &mut self.bucket_lists[depth];
        let nb = if e_len < SMALL_INTERSECT && o_len < SMALL_INTERSECT {
            small_intersect(e_slice, o_slice, buckets)
        } else {
            counting_sort_intersect(e_slice, o_slice, tmp_e, tmp_o, buckets)
        };

        for idx in (0..nb).rev() {
            let b = self.bucket_lists[depth][idx];
            self.recover(
                o_tbl,
                o_head + b.o_start,
                b.o_len,
                oks,
                e_tbl,
                e_head + b.e_start,
                b.e_len,
                eks,
                rem,
                input,
                depth + 1,
            );
        }
    }
}

/// Recover all Crypto1 LFSR states producing `ks2` (32 bits of keystream).
///
/// `input` is the word clocked into the LFSR while the keystream was
/// generated (usually 0 for mfkey32v2).
pub fn lfsr_recovery32(ks2: u32, input: u32) -> Vec<Crypto1State> {
    let mut oks = 0u32;
    for i in (1..=31).rev().step_by(2) {
        oks = (oks << 1) | bebit(ks2, i);
    }
    let mut eks = 0u32;
    for i in (0..=30).rev().step_by(2) {
        eks = (eks << 1) | bebit(ks2, i);
    }

    let mut kb = [0u8; 18];
    for (i, b) in kb.iter_mut().enumerate() {
        *b = bebit(ks2, i as u32) as u8;
    }

    let swapped_in = ((input >> 16) & 0xff) | (input << 16) | (input & 0xff00);
    let input_ctx = swapped_in << 1;

    let (mut odd_tbl, mut even_tbl) = rayon::join(
        || single_build(&kb, 1, input_ctx),
        || single_build(&kb, 0, input_ctx),
    );

    if odd_tbl.is_empty() || even_tbl.is_empty() {
        return Vec::new();
    }
    let odd_len = odd_tbl.len();
    let even_len = even_tbl.len();
    let mut tmp_e = vec![0u32; even_len];
    let mut tmp_o = vec![0u32; odd_len];

    let mut top_buckets = Vec::with_capacity(256);
    let nb = counting_sort_intersect(
        &mut even_tbl[..even_len],
        &mut odd_tbl[..odd_len],
        &mut tmp_e,
        &mut tmp_o,
        &mut top_buckets,
    );

    // Walk each top-level bucket independently in parallel. Every bucket is
    // a disjoint pair of slices from `odd_tbl`/`even_tbl`; copying them into
    // private vectors lets rayon run the recursion without aliasing.
    let top_buckets = &top_buckets[..nb];
    let odd_ref = &odd_tbl;
    let even_ref = &even_tbl;
    let per_bucket: Vec<Vec<Crypto1State>> = (0..nb)
        .into_par_iter()
        .map(|idx| {
            let b = top_buckets[idx];
            let mut o_local = odd_ref[b.o_start..b.o_start + b.o_len].to_vec();
            let mut e_local = even_ref[b.e_start..b.e_start + b.e_len].to_vec();
            let mut local = Ctx::with_capacity(1024);
            local.recover(
                &mut o_local,
                0,
                b.o_len,
                oks >> 8,
                &mut e_local,
                0,
                b.e_len,
                eks >> 8,
                7,
                (input_ctx << 1) >> 8,
                0,
            );
            local.states
        })
        .collect();

    let total: usize = per_bucket.iter().map(Vec::len).sum();
    let mut states = Vec::with_capacity(total);
    for chunk in per_bucket {
        states.extend(chunk);
    }
    states
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto1::{crypto1_create, crypto1_get_lfsr, crypto1_word, lfsr_rollback_word};

    #[test]
    fn recovers_key_from_live_keystream() {
        // Keystream from record 0 of a live device detection capture.
        let ks2 = 0x92261f48u32;
        let states = lfsr_recovery32(ks2, 0);
        assert!(states.len() > 1000);
        let key = 0xd3f7d3f7d3f7u64;
        let uid = 0x2B536563u32;
        let nt = 0xD6713998u32;
        let nr = 0xC3F514D6u32;
        let found = states.iter().any(|st| {
            let mut st = *st;
            lfsr_rollback_word(&mut st, 0, false);
            lfsr_rollback_word(&mut st, nr, true);
            lfsr_rollback_word(&mut st, uid ^ nt, false);
            crypto1_get_lfsr(&st) == key
        });
        assert!(found);
    }

    #[test]
    fn state_produces_requested_keystream() {
        let ks2 = 0x92261f48u32;
        let states = lfsr_recovery32(ks2, 0);
        for &st in states.iter().take(200) {
            let mut s = st;
            lfsr_rollback_word(&mut s, 0, false);
            assert_eq!(crypto1_word(&mut s, 0, false), ks2);
        }
    }

    #[test]
    fn synthetic_keystream_round_trip() {
        let key = 0x123456789abcu64;
        let mut s = crypto1_create(key);
        let ks = crypto1_word(&mut s, 0, false);
        let states = lfsr_recovery32(ks, 0);
        let found = states.iter().any(|st| {
            let mut st = *st;
            lfsr_rollback_word(&mut st, 0, false);
            crypto1_get_lfsr(&st) == key
        });
        assert!(found);
    }
}
