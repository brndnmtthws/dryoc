//! AArch64 Keccak-p\[1600\] on the SHA3 extension (`EOR3`, `RAX1`, `XAR`,
//! `BCAX`), two states per call. A single state goes through
//! [`permute1`](super::permute1), which picks this kernel with its second
//! half idle on Apple CPUs and the scalar permutation in
//! `keccak_scalar_aarch64.rs` elsewhere. With 24 rounds,
//! [`Kernel::permute_selected`] runs three states per call through
//! `keccak3_aarch64.rs` (this kernel's round beside a scalar state on the
//! integer registers).
//!
//! Vector `i` holds lane `i` (`x + 5 * y`) of both states, one state per
//! 64-bit half. The round is that of XKCP's `KeccakP-1600-ARMv8Asha3.S`:
//! `theta` with `EOR3` and `RAX1`, `rho` and `pi` with `XAR`, `chi` with
//! `BCAX`.
//!
//! The rounds are one `asm!` block that works on registers alone. The lanes
//! are loaded straight from, and stored straight back to, the caller's state,
//! so the working state lives only in registers and compiler spill slots
//! (which are not wiped: a wipe would only force them into memory) and no
//! copy reaches memory through a call. Control flow and memory access are
//! independent of the state.

#[cfg(any(target_vendor = "apple", test))]
use core::arch::aarch64::veorq_u64;
use core::arch::aarch64::{uint64x2_t, vcombine_u64, vcreate_u64, vdupq_n_u64, vgetq_lane_u64};
use core::arch::asm;
use core::ops::Range;

use super::keccak3_aarch64::permute3;
use super::{Companion, RC, ROUNDS_FULL};
use crate::aarch64::Sha3;

/// A kernel the running CPU has been verified to support: its variant holds
/// the [`Sha3`] token, which is what makes the permutation methods safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kernel {
    /// The SHA3 extension (`FEAT_SHA3`).
    Sha3(Sha3),
}

/// The kernel the running CPU supports, if any.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    Sha3::new().map(Kernel::Sha3)
}

impl Kernel {
    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Kernel> {
        detect().into_iter().collect()
    }

    /// Keccak-p[1600, `ROUNDS`] on one state, in place.
    #[cfg(any(target_vendor = "apple", test))]
    #[inline]
    pub(super) fn permute1<const ROUNDS: usize>(self, state: &mut [u64; 25]) {
        match self {
            Kernel::Sha3(sha3) => permute1_sha3::<ROUNDS>(sha3, state),
        }
    }

    /// For each block, Keccak-p[1600, `ROUNDS`] on one state and then the XOR
    /// of the block's whole little-endian words into the first lanes.
    #[cfg(any(target_vendor = "apple", test))]
    #[inline]
    pub(super) fn permute1_xor<const RATE: usize, const ROUNDS: usize>(
        self,
        state: &mut [u64; 25],
        blocks: &[[u8; RATE]],
    ) {
        match self {
            Kernel::Sha3(sha3) => permute1_xor_sha3::<RATE, ROUNDS>(sha3, state, blocks),
        }
    }

    /// Keccak-p[1600, `ROUNDS`] on two states, in place.
    #[inline]
    pub(super) fn permute2<const ROUNDS: usize>(self, a: &mut [u64; 25], b: &mut [u64; 25]) {
        match self {
            Kernel::Sha3(sha3) => permute2_sha3::<ROUNDS>(sha3, a, b),
        }
    }

    /// Keccak-p[1600, 24] on three states, in place.
    #[inline]
    pub(super) fn permute3(self, a: &mut [u64; 25], b: &mut [u64; 25], c: &mut [u64; 25]) {
        match self {
            Kernel::Sha3(sha3) => permute3(sha3, a, b, c),
        }
    }

    /// Applies Keccak-p[1600, `ROUNDS`] to every state in `selected` and
    /// clears their flags.
    ///
    /// With 24 rounds the states go three per call, and `companion` (given
    /// only then) has one permutation in each of the first calls: as many
    /// as fill the slots the lanes leave free, or its quota if larger,
    /// while there are at most as many as calls. With fewer rounds they go
    /// two per call, an odd one alone through the scalar permutation.
    pub(super) fn permute_selected<const ROUNDS: usize, const N: usize>(
        self,
        states: &mut [[u64; 25]; N],
        selected: &mut [bool; N],
        mut companion: Option<&mut (dyn Companion + '_)>,
    ) {
        let mut lanes = [0; N];
        let mut count = 0;
        for (lane, flag) in selected.iter_mut().enumerate() {
            if *flag {
                lanes[count] = lane;
                count += 1;
            }
            *flag = false;
        }
        let lanes = &lanes[..count];
        if ROUNDS != ROUNDS_FULL {
            debug_assert!(companion.is_none());
            let (pairs, rest) = lanes.as_chunks::<2>();
            for &pair in pairs {
                let [a, b] = states
                    .get_disjoint_mut(pair)
                    .expect("selected lanes are distinct and in bounds");
                self.permute2::<ROUNDS>(a, b);
            }
            if let &[lane] = rest {
                super::permute1::<ROUNDS>(&mut states[lane]);
            }
            return;
        }
        if count == 0 {
            return;
        }
        let calls = count.div_ceil(3);
        let mut take = match companion.as_deref_mut() {
            Some(companion) => (3 * calls - count).min(calls).max(companion.quota()),
            None => 0,
        };
        while take > (count + take).div_ceil(3) {
            take -= 1;
        }
        let calls = (count + take).div_ceil(3);
        let (mut left, mut next) = (count + take, 0);
        for call in 0..calls {
            // Three states a call and the rest in the last one: a single
            // state alone costs no more than splitting the last four into
            // two pairs.
            let size = left.min(3);
            left -= size;
            let with_companion = call < take;
            let group = &lanes[next..next + size - usize::from(with_companion)];
            next += group.len();
            let extra = match companion.as_deref_mut() {
                Some(companion) if with_companion => companion.pending(),
                _ => None,
            };
            let permuted = extra.is_some();
            self.permute_group(states, group, extra);
            if permuted && let Some(companion) = companion.as_deref_mut() {
                companion.permuted();
            }
        }
        debug_assert_eq!(next, count);
    }

    /// Keccak-p[1600, 24] on the states of `lanes` and `extra` (one to
    /// three of them) in one call.
    fn permute_group<const N: usize>(
        self,
        states: &mut [[u64; 25]; N],
        lanes: &[usize],
        extra: Option<&mut [u64; 25]>,
    ) {
        let distinct = "selected lanes are distinct and in bounds";
        match (lanes, extra) {
            (&[x, y, z], None) => {
                let [a, b, c] = states.get_disjoint_mut([x, y, z]).expect(distinct);
                self.permute3(a, b, c);
            }
            (&[x, y], Some(c)) => {
                let [a, b] = states.get_disjoint_mut([x, y]).expect(distinct);
                self.permute3(a, b, c);
            }
            (&[x, y], None) => {
                let [a, b] = states.get_disjoint_mut([x, y]).expect(distinct);
                self.permute2::<ROUNDS_FULL>(a, b);
            }
            (&[x], Some(b)) => self.permute2::<ROUNDS_FULL>(&mut states[x], b),
            (&[x], None) => super::permute1::<ROUNDS_FULL>(&mut states[x]),
            (&[], Some(a)) => super::permute1::<ROUNDS_FULL>(a),
            // A call reserved for the companion alone, which had no
            // permutation left.
            (&[], None) => {}
            _ => unreachable!("one to three states per call"),
        }
    }
}

/// Calls `$m!` with `$args` and then, for each lane `i`: `i`, a variable to
/// hold it, and the register it is in between rounds.
macro_rules! with_lanes {
    ($m:ident!($($args:tt)*)) => {
        $m!($($args)*;
            0 s0 "v0", 1 s1 "v1", 2 s2 "v2", 3 s3 "v3", 4 s4 "v4",
            5 s5 "v5", 6 s6 "v6", 7 s7 "v7", 8 s8 "v8", 9 s9 "v9",
            10 s10 "v10", 11 s11 "v11", 12 s12 "v12", 13 s13 "v13", 14 s14 "v14",
            15 s15 "v15", 16 s16 "v16", 17 s17 "v17", 18 s18 "v18", 19 s19 "v19",
            20 s20 "v20", 21 s21 "v21", 22 s22 "v22", 23 s23 "v23", 24 s24 "v24")
    };
}

/// `$rounds` rounds on the lane vectors in the variables `$s`.
///
/// The round is assembly because its instruction order decides its speed on
/// Apple CPUs, and the compiler reorders intrinsics. On an Apple M3 Max, a
/// search over the possible orders gained at most 1% over this regular one.
macro_rules! rounds {
    ($rounds:expr; $($i:literal $s:ident $v:tt),*) => {{
        const { assert!($rounds > 0) };
        let Range { start, end } = RC[RC.len() - $rounds..].as_ptr_range();
        // SAFETY: the calling functions enable `sha3`. The block reads one
        // constant per round from `rc` until it reaches `end`, exactly the last
        // `$rounds` (more than zero) of `RC`. It uses no stack, and every
        // register it writes is an output. The addresses are passed as `u64`
        // to zero-extend them on ILP32.
        unsafe {
            asm!(
                "2:",
                // theta: the column parities, taking the rows chi finished first
                // first, then the five values to add to the columns.
                "eor3 v25.16b, v20.16b, v15.16b, v10.16b",
                "eor3 v28.16b, v21.16b, v16.16b, v11.16b",
                "eor3 v26.16b, v22.16b, v17.16b, v12.16b",
                "eor3 v30.16b, v23.16b, v18.16b, v13.16b",
                "eor3 v27.16b, v24.16b, v19.16b, v14.16b",
                "eor3 v25.16b, v25.16b, v5.16b, v0.16b",
                "eor3 v28.16b, v28.16b, v6.16b, v1.16b",
                "eor3 v26.16b, v26.16b, v7.16b, v2.16b",
                "eor3 v30.16b, v30.16b, v8.16b, v3.16b",
                "eor3 v27.16b, v27.16b, v9.16b, v4.16b",
                "rax1 v29.2d, v27.2d, v28.2d",
                "rax1 v31.2d, v28.2d, v30.2d",
                "rax1 v28.2d, v30.2d, v25.2d",
                "rax1 v30.2d, v25.2d, v26.2d",
                "rax1 v27.2d, v26.2d, v27.2d",
                // The rest of theta, rho and pi, each lane into a register that is
                // already free.
                "eor v0.16b, v0.16b, v29.16b",
                "xar v25.2d, v1.2d, v30.2d, #63",
                "xar v1.2d, v6.2d, v30.2d, #20",
                "xar v6.2d, v9.2d, v28.2d, #44",
                "xar v9.2d, v22.2d, v31.2d, #3",
                "xar v22.2d, v14.2d, v28.2d, #25",
                "xar v14.2d, v20.2d, v29.2d, #46",
                "xar v26.2d, v2.2d, v31.2d, #2",
                "xar v2.2d, v12.2d, v31.2d, #21",
                "xar v12.2d, v13.2d, v27.2d, #39",
                "xar v13.2d, v19.2d, v28.2d, #56",
                "xar v19.2d, v23.2d, v27.2d, #8",
                "xar v23.2d, v15.2d, v29.2d, #23",
                "xar v15.2d, v4.2d, v28.2d, #37",
                "xar v28.2d, v24.2d, v28.2d, #50",
                "xar v24.2d, v21.2d, v30.2d, #62",
                "xar v8.2d, v8.2d, v27.2d, #9",
                "xar v4.2d, v16.2d, v30.2d, #19",
                "xar v16.2d, v5.2d, v29.2d, #28",
                "xar v5.2d, v3.2d, v27.2d, #36",
                "xar v27.2d, v18.2d, v27.2d, #43",
                "xar v3.2d, v17.2d, v31.2d, #49",
                "xar v30.2d, v11.2d, v30.2d, #54",
                "xar v31.2d, v7.2d, v31.2d, #58",
                "xar v29.2d, v10.2d, v29.2d, #61",
                // chi, from the last row up, so that each lane's own register is
                // free by the time it is written.
                "bcax v20.16b, v26.16b, v22.16b, v8.16b",
                "bcax v21.16b, v8.16b, v23.16b, v22.16b",
                "bcax v22.16b, v22.16b, v24.16b, v23.16b",
                "bcax v23.16b, v23.16b, v26.16b, v24.16b",
                "bcax v24.16b, v24.16b, v8.16b, v26.16b",
                "ld1r {{v26.2d}}, [{rc}], #8",
                "bcax v17.16b, v30.16b, v19.16b, v3.16b",
                "bcax v18.16b, v3.16b, v15.16b, v19.16b",
                "bcax v19.16b, v19.16b, v16.16b, v15.16b",
                "bcax v15.16b, v15.16b, v30.16b, v16.16b",
                "bcax v16.16b, v16.16b, v3.16b, v30.16b",
                "bcax v10.16b, v25.16b, v12.16b, v31.16b",
                "bcax v11.16b, v31.16b, v13.16b, v12.16b",
                "bcax v12.16b, v12.16b, v14.16b, v13.16b",
                "bcax v13.16b, v13.16b, v25.16b, v14.16b",
                "bcax v14.16b, v14.16b, v31.16b, v25.16b",
                "bcax v7.16b, v29.16b, v9.16b, v4.16b",
                "bcax v8.16b, v4.16b, v5.16b, v9.16b",
                "bcax v9.16b, v9.16b, v6.16b, v5.16b",
                "bcax v5.16b, v5.16b, v29.16b, v6.16b",
                "bcax v6.16b, v6.16b, v4.16b, v29.16b",
                "bcax v3.16b, v27.16b, v0.16b, v28.16b",
                "bcax v4.16b, v28.16b, v1.16b, v0.16b",
                "bcax v0.16b, v0.16b, v2.16b, v1.16b",
                "bcax v1.16b, v1.16b, v27.16b, v2.16b",
                "bcax v2.16b, v2.16b, v28.16b, v27.16b",
                // iota
                "eor v0.16b, v0.16b, v26.16b",
                "cmp {rc}, {end}",
                "b.ne 2b",
                rc = inout(reg) start as usize as u64 => _,
                end = in(reg) end as usize as u64,
                $(inout($v) $s,)*
                out("v25") _, out("v26") _, out("v27") _, out("v28") _,
                out("v29") _, out("v30") _, out("v31") _,
                options(pure, readonly, nostack),
            );
        }
    }};
}

/// Loads lane `i` with `$load!(i)`, runs `$rounds` rounds and hands each
/// result to `$store!(i, v)`.
///
/// The lanes are named locals rather than an array, so keeping them in
/// registers needs no array scalarization at any opt-level.
macro_rules! permute {
    ($rounds:expr, $load:ident, $store:ident; $($i:literal $s:ident $v:tt),*) => {
        $(let mut $s: uint64x2_t = $load!($i);)*
        rounds!($rounds; $($i $s $v),*);
        $($store!($i, $s);)*
    };
}

/// Like `permute!`, but runs `$rounds` rounds for each of `$blocks` (byte
/// arrays), XORing the block into the first lanes after them.
#[cfg(any(target_vendor = "apple", test))]
macro_rules! permute_xor {
    ($rounds:expr, $blocks:ident, $load:ident, $store:ident;
     $($i:literal $s:ident $v:tt),*) => {
        $(let mut $s: uint64x2_t = $load!($i);)*
        for block in $blocks {
            rounds!($rounds; $($i $s $v),*);
            let words = block.as_chunks::<8>().0;
            $(if let Some(word) = words.get($i) {
                $s = veorq_u64($s, low(u64::from_le_bytes(*word)));
            })*
        }
        $($store!($i, $s);)*
    };
}

/// `lane` in the low half and zero in the high half.
#[cfg(any(target_vendor = "apple", test))]
#[inline]
#[target_feature(enable = "neon")]
fn low(lane: u64) -> uint64x2_t {
    vcombine_u64(vcreate_u64(lane), vcreate_u64(0))
}

/// Keccak-p[1600, `ROUNDS`] on two states, `a` in the low halves and `b` in
/// the high halves.
#[target_feature(enable = "neon,sha3")]
fn permute2_sha3_unchecked<const ROUNDS: usize>(a: &mut [u64; 25], b: &mut [u64; 25]) {
    macro_rules! load {
        ($i:literal) => {
            vcombine_u64(vcreate_u64(a[$i]), vcreate_u64(b[$i]))
        };
    }
    macro_rules! store {
        ($i:literal, $v:ident) => {
            a[$i] = vgetq_lane_u64::<0>($v);
            b[$i] = vgetq_lane_u64::<1>($v);
        };
    }
    with_lanes!(permute!(ROUNDS, load, store));
}

/// [`permute2_sha3_unchecked`], safe to call with a [`Sha3`] token.
#[inline(always)]
fn permute2_sha3<const ROUNDS: usize>(_: Sha3, a: &mut [u64; 25], b: &mut [u64; 25]) {
    // SAFETY: a `Sha3` token exists only after detection of `sha3`, which
    // implies the `neon` the kernel is also compiled for.
    unsafe { permute2_sha3_unchecked::<ROUNDS>(a, b) }
}

/// Keccak-p[1600, `ROUNDS`] on one state in the low halves, the high halves
/// computing a public all-zero state.
#[cfg(any(target_vendor = "apple", test))]
#[target_feature(enable = "neon,sha3")]
fn permute1_sha3_unchecked<const ROUNDS: usize>(state: &mut [u64; 25]) {
    macro_rules! load {
        ($i:literal) => {
            low(state[$i])
        };
    }
    macro_rules! store {
        ($i:literal, $v:ident) => {
            state[$i] = vgetq_lane_u64::<0>($v);
        };
    }
    with_lanes!(permute!(ROUNDS, load, store));
}

/// [`permute1_sha3_unchecked`], safe to call with a [`Sha3`] token.
#[cfg(any(target_vendor = "apple", test))]
#[inline(always)]
fn permute1_sha3<const ROUNDS: usize>(_: Sha3, state: &mut [u64; 25]) {
    // SAFETY: a `Sha3` token exists only after detection of `sha3`, which
    // implies the `neon` the kernel is also compiled for.
    unsafe { permute1_sha3_unchecked::<ROUNDS>(state) }
}

/// For each block, [`permute1_sha3_unchecked`] and then the XOR of the block
/// into the first lanes. The state stays in registers between blocks.
#[cfg(any(target_vendor = "apple", test))]
#[target_feature(enable = "neon,sha3")]
fn permute1_xor_sha3_unchecked<const RATE: usize, const ROUNDS: usize>(
    state: &mut [u64; 25],
    blocks: &[[u8; RATE]],
) {
    macro_rules! load {
        ($i:literal) => {
            low(state[$i])
        };
    }
    macro_rules! store {
        ($i:literal, $v:ident) => {
            state[$i] = vgetq_lane_u64::<0>($v);
        };
    }
    with_lanes!(permute_xor!(ROUNDS, blocks, load, store));
}

/// [`permute1_xor_sha3_unchecked`], safe to call with a [`Sha3`] token.
#[cfg(any(target_vendor = "apple", test))]
#[inline(always)]
fn permute1_xor_sha3<const RATE: usize, const ROUNDS: usize>(
    _: Sha3,
    state: &mut [u64; 25],
    blocks: &[[u8; RATE]],
) {
    // SAFETY: a `Sha3` token exists only after detection of `sha3`, which
    // implies the `neon` the kernel is also compiled for.
    unsafe { permute1_xor_sha3_unchecked::<RATE, ROUNDS>(state, blocks) }
}

/// Fixed-size SHAKE256 for the final two WOTS chains. Only the eight input
/// words and two digest words per lane need to reach memory. The permutation
/// runs the same rounds as the full-state kernel.
#[target_feature(enable = "neon,sha3")]
fn shake256_64_unchecked(a: &mut [u64; 8], b: &mut [u64; 8]) {
    macro_rules! load {
        ($i:literal) => {
            match $i {
                i @ 0..=7 => vcombine_u64(vcreate_u64(a[i]), vcreate_u64(b[i])),
                8 => vdupq_n_u64(u64::from(super::DOMAIN_SHAKE)),
                16 => vdupq_n_u64(1 << 63),
                _ => vdupq_n_u64(0),
            }
        };
    }
    macro_rules! store {
        ($i:literal, $v:ident) => {
            if let i @ 0..=1 = $i {
                a[6 + i] = vgetq_lane_u64::<0>($v);
                b[6 + i] = vgetq_lane_u64::<1>($v);
            }
        };
    }
    with_lanes!(permute!(ROUNDS_FULL, load, store));
}

#[inline(always)]
pub(super) fn shake256_64(_: Sha3, a: &mut [u64; 8], b: &mut [u64; 8]) {
    // SAFETY: the token proves the required SHA3 and NEON features.
    unsafe { shake256_64_unchecked(a, b) }
}
