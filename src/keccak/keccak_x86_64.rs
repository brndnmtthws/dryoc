//! Keccak-p\[1600\] on x86-64: the choice of kernels, and the round and loads
//! the vector kernels share.
//!
//! - `keccak_bmi_x86_64.rs`: one state on the integer registers.
//! - `keccak_avx2_x86_64.rs`: four states in `ymm` vectors.
//! - `keccak_avx512_x86_64.rs`: one state in `xmm` vectors, four in `ymm` and
//!   eight in `zmm`.
//!
//! In the kernels for several states vector `i` holds lane `i` (`x + 5 * y`)
//! of every state, one state per 64-bit word, so each step of a round is the
//! scalar step on vectors. The states are transposed into that layout on
//! load and back on store, 4x4 or 8x8 words at a time. Control flow and
//! memory access are independent of the states.
//!
//! The vector kernels run the same `round!` on their own vector type, in the
//! order of the portable permutation in `keccak_soft.rs`. It computes theta's
//! `d` first and then one output row at a time, from the five lanes that rho
//! and pi bring together to their chi. The order matters on AMD CPUs, whose
//! vector rotates run on only two of the four vector pipes: on Zen 4 and Zen 5
//! the vector rounds take about 17% less time than with all of theta, all of
//! rho and pi and then all of chi (one state in `xmm` vectors 760 to 780 cycles
//! instead of 915 to 930), and on Intel CPUs about as long or less.
//!
//! Each kernel is one function body whose lanes are indexed only by
//! constants (loads, transposes, rounds and stores are macros), so the
//! working state lives in registers and compiler spill slots. Rust cannot
//! reliably wipe those, and wiping them would force the values into memory,
//! so the kernels add no wipes of their own.
//!
//! On a Xeon 6975P-C four states in `ymm` vectors take a tenth longer than
//! one in `xmm` vectors, and eight in `zmm` vectors one and a half times as
//! long as four. [`Kernel::permute_selected`] groups the states accordingly.

use super::keccak_avx2_x86_64::{permute4_avx2, shake256_words4_avx2};
use super::keccak_avx512_x86_64::{
    permute1_avx512vl, permute4_avx512vl, permute8, shake256_words4_avx512vl, shake256_words8,
};
use super::keccak_bmi_x86_64::permute1_bmi;
use super::{Companion, permute1};
use crate::x86::Bmi;
use crate::x86_64::{Avx2, Avx512Vl};

/// A kernel for one state that the running CPU has been verified to support.
/// Where both are available the AVX-512VL one is preferred: it takes as long
/// as the other on a Xeon 6975P-C (Granite Rapids), 8% less time on Zen 5,
/// and about 20% less on Zen 4, Ice Lake and Skylake-X.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Single {
    /// Integer registers, with `andn` for chi and `rorx` for the rotations.
    Bmi(Bmi),
    /// The low halves of `xmm` vectors.
    Avx512Vl(Avx512Vl),
}

impl Single {
    /// The best kernel the running CPU supports.
    #[inline]
    pub(super) fn detect() -> Option<Self> {
        if let Some(token) = Avx2::new().and_then(Avx2::avx512vl) {
            return Some(Self::Avx512Vl(token));
        }
        Bmi::new().map(Self::Bmi)
    }

    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Self> {
        let bmi = Bmi::new().map(Self::Bmi);
        let avx512vl = Avx2::new().and_then(Avx2::avx512vl).map(Self::Avx512Vl);
        bmi.into_iter().chain(avx512vl).collect()
    }

    /// Keccak-p[1600, `ROUNDS`] on one state, in place.
    #[inline]
    pub(super) fn permute<const ROUNDS: usize>(self, state: &mut [u64; 25]) {
        match self {
            Self::Bmi(token) => permute1_bmi::<ROUNDS>(token, state),
            Self::Avx512Vl(token) => permute1_avx512vl::<ROUNDS>(token, state),
        }
    }
}

/// The kernels for several states the running CPU has been verified to
/// support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Kernel {
    avx2: Avx2,
    /// Also holds the eight-state kernels, which need only AVX-512F.
    avx512vl: Option<Avx512Vl>,
}

/// The best kernels the running CPU supports.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    let avx2 = Avx2::new()?;
    Some(Kernel {
        avx2,
        avx512vl: avx2.avx512vl(),
    })
}

/// The calls one permutation step makes: `wide` with up to eight states and
/// `narrow` with up to four.
#[derive(Clone, Copy)]
struct Calls {
    wide: usize,
    narrow: usize,
}

impl Kernel {
    /// Every kernel the running CPU supports, including the AVX2-only one
    /// on AVX-512VL machines.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Kernel> {
        let mut kernels = alloc::vec::Vec::new();
        if let Some(kernel) = detect() {
            if kernel.avx512vl.is_some() {
                kernels.push(Kernel {
                    avx512vl: None,
                    ..kernel
                });
            }
            kernels.push(kernel);
        }
        kernels
    }

    /// The preferred number of states for work that can be batched freely.
    pub(super) fn lanes(self) -> usize {
        if self.avx512vl.is_some() { 8 } else { 4 }
    }

    /// The relative time of `calls`, in halves of a single permutation. With
    /// AVX-512 a call with four states takes about as long as one with a
    /// single state, and with AVX2 one and a half times as long.
    fn cost(self, calls: Calls) -> usize {
        3 * calls.wide + if self.avx512vl.is_some() { 2 } else { 3 } * calls.narrow
    }

    /// The cheapest calls for `count` states and `take` permutations of a
    /// companion, which must all be in different calls.
    fn calls(self, count: usize, take: usize) -> Calls {
        let total = count + take;
        let widest = if self.avx512vl.is_some() {
            total.div_ceil(8)
        } else {
            0
        };
        (0..=widest)
            .map(|wide| Calls {
                wide,
                narrow: total
                    .saturating_sub(8 * wide)
                    .div_ceil(4)
                    .max(take.saturating_sub(wide)),
            })
            .min_by_key(|&calls| self.cost(calls))
            .expect("a range with at least one element")
    }

    /// Applies Keccak-p[1600, `ROUNDS`] to the states in `selected` in lane
    /// order, eight or four at a time as [`calls`](Self::calls) finds
    /// cheapest and a leftover one alone.
    ///
    /// `companion` has at most one permutation in each call: its quota, or
    /// more where that costs less than its own permutations.
    pub(super) fn permute_selected<const ROUNDS: usize, const N: usize>(
        self,
        states: &mut [[u64; 25]; N],
        selected: [bool; N],
        mut companion: Option<&mut (dyn Companion + '_)>,
    ) {
        let count = selected.iter().filter(|s| **s).count();
        if count == 0 {
            return;
        }
        let mut take = companion.as_deref_mut().map_or(0, |c| c.quota());
        let mut calls = self.calls(count, take);
        if companion
            .as_deref_mut()
            .is_some_and(|c| c.pending().is_some())
        {
            // A permutation taken along saves the companion one of its own.
            const SAVED: usize = 2;
            for more in take + 1..=count.div_ceil(4) {
                let better = self.calls(count, more);
                if self.cost(better) + SAVED * take < self.cost(calls) + SAVED * more {
                    (calls, take) = (better, more);
                }
            }
        }
        let mut lanes = states
            .iter_mut()
            .zip(selected)
            .filter_map(|(state, selected)| selected.then_some(state));
        for call in 0..calls.wide + calls.narrow {
            let mut extra = match companion.as_deref_mut() {
                Some(companion) if call < take => companion.pending(),
                _ => None,
            };
            let permuted = extra.is_some();
            let mut next = || extra.take().or_else(|| lanes.next());
            if let Some(token) = self.avx512vl
                && call < calls.wide
            {
                permute8::<ROUNDS>(token, core::array::from_fn(|_| next()));
            } else {
                self.permute4::<ROUNDS>(core::array::from_fn(|_| next()));
            }
            if permuted && let Some(companion) = companion.as_deref_mut() {
                companion.permuted();
            }
        }
        debug_assert!(lanes.next().is_none());
    }

    /// Keccak-p[1600, `ROUNDS`] on up to four states, the missing ones last.
    #[inline]
    fn permute4<const ROUNDS: usize>(self, states: [Option<&mut [u64; 25]>; 4]) {
        match (states, self.avx512vl) {
            // A call for a companion that had no permutation left.
            ([None, ..], _) => {}
            ([Some(state), None, ..], _) => permute1::<ROUNDS>(state),
            (states, Some(token)) => permute4_avx512vl::<ROUNDS>(token, states),
            (states, None) => permute4_avx2::<ROUNDS>(self.avx2, states),
        }
    }

    /// [`shake256_words`](super::shake256_words) on all blocks but at most
    /// one, which is quicker alone; returns their number.
    pub(super) fn shake256_words<const W: usize>(
        self,
        mut blocks: &mut [[u64; W]],
        count: u8,
    ) -> usize {
        let len = blocks.len();
        while blocks.len() > 1 {
            let (group, rest) = blocks.split_at_mut(blocks.len().min(self.lanes()));
            match self.avx512vl {
                Some(token) if group.len() > 4 => shake256_words8(token, group, count),
                Some(token) => shake256_words4_avx512vl(token, group, count),
                None => shake256_words4_avx2(self.avx2, group, count),
            }
            blocks = rest;
        }
        len - blocks.len()
    }
}

/// One round of Keccak-p from the lanes `$a` to the lanes `$e` with the
/// constant `$rc`, in the operations of the kernel's word type:
/// `$xor!(a, b)`, `$xor3!(a, b, c)`, `$chi!(a, b, c) = a ^ (!b & c)`,
/// `$rotl!(v, n)` for a constant `n < 64`, and `$splat!(word)`.
macro_rules! round {
    (
        $a:ident => $e:ident, $rc:expr,
        $xor:ident, $xor3:ident, $chi:ident, $rotl:ident, $splat:ident
    ) => {{
        // theta: the column parities `c`, and `d[x] = c[x - 1] ^ (c[x + 1]
        // <<< 1)`.
        let mut c = [$a[0]; 5];
        unroll5!(X, {
            c[X] = $xor3!($a[X], $a[X + 5], $a[X + 10]);
        });
        unroll5!(X, {
            c[X] = $xor3!(c[X], $a[X + 15], $a[X + 20]);
        });
        let mut d = c;
        unroll5!(X, {
            d[X] = $xor!(c[(X + 4) % 5], $rotl!(c[(X + 1) % 5], 1));
        });
        unroll5!(Y, {
            // The XOR of `d`, rho and pi: lane `(x + 3y, x)` moves to `(x,
            // y)`.
            let mut b = d;
            unroll5!(X, {
                const FROM: usize = (X + 3 * Y) % 5;
                b[X] = $rotl!($xor!($a[FROM + 5 * X], d[FROM]), RHO[FROM + 5 * X]);
            });
            unroll5!(X, {
                $e[X + 5 * Y] = $chi!(b[X], b[(X + 1) % 5], b[(X + 2) % 5]);
            });
            if Y == 0 {
                // iota; the constant's bit pattern is XORed as is.
                let first = $e[0];
                $e[0] = $xor!(first, $splat!($rc));
            }
        });
    }};
}

/// The rounds of Keccak-p on the lanes `$a`, one per constant in the constant
/// expression `$rc: &[u64]`, whose length is even: two per iteration, the
/// second back into `$a`, so no lane is copied between rounds. The rest is as
/// for `round!`.
macro_rules! rounds {
    ($a:ident, $rc:expr, $($op:ident),+) => {
        for rc in const { $rc.as_chunks::<2>().0 } {
            // Every lane is overwritten.
            let mut e = $a;
            round!($a => e, rc[0], $($op),+);
            round!(e => $a, rc[1], $($op),+);
        }
    };
}

macro_rules! splat256 {
    ($word:expr) => {
        _mm256_set1_epi64x($word as i64)
    };
}

/// Transposes the 4x4 matrix of 64-bit words in the `[__m256i; 4]` `$r`; its
/// own inverse.
macro_rules! transpose4 {
    ($r:expr) => {{
        let r: [__m256i; 4] = $r;
        let t0 = _mm256_unpacklo_epi64(r[0], r[1]);
        let t1 = _mm256_unpackhi_epi64(r[0], r[1]);
        let t2 = _mm256_unpacklo_epi64(r[2], r[3]);
        let t3 = _mm256_unpackhi_epi64(r[2], r[3]);
        [
            _mm256_permute2x128_si256::<0x20>(t0, t2),
            _mm256_permute2x128_si256::<0x20>(t1, t3),
            _mm256_permute2x128_si256::<0x31>(t0, t2),
            _mm256_permute2x128_si256::<0x31>(t1, t3),
        ]
    }};
}

/// Words `$k..$k + 4` (`$k` a multiple of 4) of the four arrays of words
/// `$s`, one vector per word.
macro_rules! load_words_x4 {
    ($s:ident, $k:expr) => {{
        macro_rules! row {
            ($i: literal) => {
                load_words(&$s[$i].as_chunks::<4>().0[$k / 4])
            };
        }
        transpose4!([row!(0), row!(1), row!(2), row!(3)])
    }};
}

/// Word `$k` of the four arrays of words `$s` as one vector.
macro_rules! gather_x4 {
    ($s:ident, $k:expr) => {
        _mm256_setr_epi64x(
            $s[0][$k] as i64,
            $s[1][$k] as i64,
            $s[2][$k] as i64,
            $s[3][$k] as i64,
        )
    };
}

/// Word `$i` of the `__m256i` `$v`, for a constant `$i < 4`.
macro_rules! word256 {
    ($v:expr, $i:expr) => {
        _mm256_extract_epi64::<{ $i as i32 }>($v) as u64
    };
}

/// Runs `$body` with `$j` bound to each of the listed constants.
macro_rules! each {
    ($j:ident in [$($value:literal)+] $body:block) => {
        $({
            const $j: usize = $value;
            $body
        })+
    };
}

/// Four states' kernel body: loads the lanes of `$states: [Option<&mut
/// [u64; 25]>; 4]` (a missing state is all zero), runs `$rounds!(a, rc)` and
/// stores them back.
macro_rules! permute4_body {
    ($states:ident, $count:expr, $rounds:ident) => {{
        const { assert!($count.is_multiple_of(2)) };
        let mut a = [_mm256_setzero_si256(); 25];
        {
            let zero = &[0; 25];
            let s: [&[u64; 25]; 4] = $states.each_ref().map(|s| s.as_deref().unwrap_or(zero));
            each!(K in [0 4 8 12 16 20] {
                [a[K], a[K + 1], a[K + 2], a[K + 3]] = load_words_x4!(s, K);
            });
            a[24] = gather_x4!(s, 24);
        }
        $rounds!(a, round_constants::<$count>());
        each!(K in [0 4 8 12 16 20] {
            [a[K], a[K + 1], a[K + 2], a[K + 3]] =
                transpose4!([a[K], a[K + 1], a[K + 2], a[K + 3]]);
        });
        each!(I in [0 1 2 3] {
            if let Some(state) = &mut $states[I] {
                each!(K in [0 4 8 12 16 20] {
                    store_words(&mut state.as_chunks_mut::<4>().0[K / 4], a[K + I]);
                });
                state[24] = word256!(a[24], I);
            }
        });
    }};
}

/// `count` dependent short hashes per lane (see
/// [`shake256_words`](super::shake256_words)): the `W` input words of every
/// lane are in the vectors `$w`, and each pass replaces the last two with the
/// digest. The last iteration of the rounds is separate so the compiler
/// drops the lanes the digest does not need.
macro_rules! short_hashes {
    ($w:ident, $count:ident, $zero:expr, $splat:ident, $add:path, $rounds:ident) => {
        for pass in 0..$count {
            if pass != 0 {
                $w[5] = $add($w[5], $splat!(1u64 << 56));
            }
            let mut a = [$zero; 25];
            each!(I in [0 1 2 3 4 5 6 7] {
                a[I] = $w[I];
            });
            each!(I in [8 9] {
                if I < W {
                    a[I] = $w[I];
                }
            });
            a[W] = $splat!(u64::from(DOMAIN_SHAKE));
            a[RATE_256 / 8 - 1] = $splat!(1u64 << 63);
            $rounds!(a, RC.split_at(ROUNDS_FULL - 2).0);
            $rounds!(a, RC.split_at(ROUNDS_FULL - 2).1);
            $w[W - 2] = a[0];
            $w[W - 1] = a[1];
        }
    };
}

/// Four lanes' [`shake256_words`](super::shake256_words) kernel body;
/// missing blocks are all zero.
macro_rules! shake256_words4_body {
    ($blocks:ident, $count:ident, $rounds:ident) => {{
        const { assert!(W == 8 || W == 10) };
        let mut w = [_mm256_setzero_si256(); W];
        {
            let zero = &[0; W];
            let s: [&[u64; W]; 4] = core::array::from_fn(|i| $blocks.get(i).unwrap_or(zero));
            each!(K in [0 4] {
                [w[K], w[K + 1], w[K + 2], w[K + 3]] = load_words_x4!(s, K);
            });
            each!(K in [8 9] {
                if K < W {
                    w[K] = gather_x4!(s, K);
                }
            });
        }
        short_hashes!(w, $count, _mm256_setzero_si256(), splat256, _mm256_add_epi64, $rounds);
        each!(I in [0 1 2 3] {
            if let Some(block) = $blocks.get_mut(I) {
                block[W - 2] = word256!(w[W - 2], I);
                block[W - 1] = word256!(w[W - 1], I);
            }
        });
    }};
}
