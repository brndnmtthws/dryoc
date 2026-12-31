//! 4-way AVX2 and AVX-512VL Keccak-p[1600], and single-state kernels.
//!
//! Four independent states are permuted together: vector `i` holds lane
//! `i` (`x + 5 * y`) of all four, one state per 64-bit word, so each step
//! of a round is the scalar step on vectors. The states are transposed into
//! that layout on load and back on store, 4x4 words at a time. AVX-512VL
//! adds word rotates, ternary logic for chi and column parity, and 16 more
//! vector registers for the permutation. Control flow and memory access are
//! independent of the state.
//!
//! One state alone runs the same AVX-512VL round with a lane in the low word
//! of each vector, or else the portable permutation compiled with BMI1 and
//! BMI2: `andn` serves chi and `rorx` rotates into another register.

use core::arch::x86_64::{
    __m256i, _mm256_andnot_si256, _mm256_extract_epi64, _mm256_or_si256, _mm256_set1_epi64x,
    _mm256_setr_epi8, _mm256_setr_epi64x, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_slli_epi64, _mm256_srli_epi64, _mm256_xor_si256,
};

use zeroize::Zeroize;

use super::{RC, RHO, keccak_soft, round_constants};
use crate::x86::Bmi;
use crate::x86_64::{Avx2, Avx512Vl, load_words, store_words, transpose_words};

/// Both round loops use the same AVX2 transpose on entry and exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Kernel {
    avx2: Avx2,
    avx512vl: Option<Avx512Vl>,
}

/// The best kernel the running CPU supports.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    let avx2 = Avx2::new()?;
    Some(Kernel {
        avx2,
        avx512vl: avx2.avx512vl(),
    })
}

impl Kernel {
    /// Every kernel the running CPU supports, including the AVX2-only loop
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

    /// Applies Keccak-p[1600, `ROUNDS`] to the states in `selected`, four
    /// at a time in lane order, and clears their flags. Two or three
    /// leftover states run beside spare zero states; a single leftover
    /// stays selected for the caller's single-state permutation.
    pub(super) fn permute_selected<const ROUNDS: usize, const N: usize>(
        self,
        states: &mut [[u64; 25]; N],
        selected: &mut [bool; N],
    ) {
        let mut lanes = [0; N];
        let mut count = 0;
        for (lane, _) in selected.iter().enumerate().filter(|(_, s)| **s) {
            lanes[count] = lane;
            count += 1;
        }
        let (groups, rest) = lanes[..count].as_chunks::<4>();
        for &group in groups {
            self.permute4::<ROUNDS>(
                states
                    .get_disjoint_mut(group)
                    .expect("selected lanes are distinct and in bounds"),
            );
        }
        if let &[l0, l1, l2] = rest {
            let [s0, s1, s2] = states
                .get_disjoint_mut([l0, l1, l2])
                .expect("selected lanes are distinct and in bounds");
            self.permute4::<ROUNDS>([s0, s1, s2, &mut [0; 25]]);
        } else if let &[l0, l1] = rest {
            let [s0, s1] = states
                .get_disjoint_mut([l0, l1])
                .expect("selected lanes are distinct and in bounds");
            self.permute4::<ROUNDS>([s0, s1, &mut [0; 25], &mut [0; 25]]);
        }
        let done = count - usize::from(rest.len() == 1);
        for &lane in &lanes[..done] {
            selected[lane] = false;
        }
    }

    /// Keccak-p[1600, `ROUNDS`] on four states.
    #[inline]
    fn permute4<const ROUNDS: usize>(self, states: [&mut [u64; 25]; 4]) {
        permute4_avx2::<ROUNDS>(self.avx2, states, self.avx512vl)
    }
}

/// Rotates every 64-bit word of `$v` left by the constant `$n < 64`: a byte
/// shuffle for 8 and 56, otherwise a pair of shifts.
macro_rules! rotl {
    ($v:expr, $n:expr, $bytes:expr) => {{
        let v = $v;
        match $n {
            0 => v,
            8 => _mm256_shuffle_epi8(v, $bytes.rol8),
            56 => _mm256_shuffle_epi8(v, $bytes.rol56),
            _ => _mm256_or_si256(
                _mm256_slli_epi64::<{ $n as i32 }>(v),
                _mm256_srli_epi64::<{ 64 - $n as i32 }>(v),
            ),
        }
    }};
}

/// `vpshufb` tables (per 128-bit half) rotating every 64-bit word left by
/// 8 and by 56 bits.
#[derive(Clone, Copy)]
struct ByteRotations {
    rol8: __m256i,
    rol56: __m256i,
}

impl ByteRotations {
    #[inline]
    #[target_feature(enable = "avx2")]
    fn new() -> Self {
        Self {
            rol8: _mm256_setr_epi8(
                7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3, 4, 5, 6, 15,
                8, 9, 10, 11, 12, 13, 14,
            ),
            rol56: _mm256_setr_epi8(
                1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0, 9,
                10, 11, 12, 13, 14, 15, 8,
            ),
        }
    }
}

/// One Keccak-p round on four packed states. Both kernels share the lane
/// mapping. LLVM combines the Boolean operations into ternary logic on
/// AVX-512VL.
macro_rules! round {
    ($a:ident, $rc:ident, $rotate:ident) => {{
        // theta: the column parities `c`, then `d[x] = c[x - 1] ^ (c[x + 1] <<<
        // 1)`.
        let mut c = [_mm256_setzero_si256(); 5];
        unroll5!(X, {
            c[X] = _mm256_xor_si256(
                _mm256_xor_si256($a[X], $a[X + 5]),
                _mm256_xor_si256(_mm256_xor_si256($a[X + 10], $a[X + 15]), $a[X + 20]),
            );
        });
        let mut d = [_mm256_setzero_si256(); 5];
        unroll5!(X, {
            d[X] = _mm256_xor_si256(c[(X + 4) % 5], $rotate!(c[(X + 1) % 5], 1));
        });
        // theta's XOR of `d`, rho and pi: lane `(x, y)` moves to `(y, 2x +
        // 3y)`.
        let mut b = [_mm256_setzero_si256(); 25];
        unroll5!(Y, {
            unroll5!(X, {
                b[Y + 5 * ((2 * X + 3 * Y) % 5)] =
                    $rotate!(_mm256_xor_si256($a[X + 5 * Y], d[X]), RHO[X + 5 * Y]);
            });
        });
        // chi.
        unroll5!(Y, {
            unroll5!(X, {
                $a[X + 5 * Y] = _mm256_xor_si256(
                    b[X + 5 * Y],
                    _mm256_andnot_si256(b[(X + 1) % 5 + 5 * Y], b[(X + 2) % 5 + 5 * Y]),
                );
            });
        });
        // iota; the constant's bit pattern is XORed as is.
        $a[0] = _mm256_xor_si256($a[0], _mm256_set1_epi64x($rc as i64));
    }};
}

/// [`rotl!`] with the AVX-512VL rotate instruction.
macro_rules! rotl_avx512vl {
    ($v:expr, $n:expr) => {
        core::arch::x86_64::_mm256_rol_epi64::<{ $n as i32 }>($v)
    };
}

#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn rounds_avx512vl_unchecked<const ROUNDS: usize>(a: &mut [__m256i; 25]) {
    for &rc in &RC[24 - ROUNDS..] {
        round!(a, rc, rotl_avx512vl);
    }
}

#[inline(always)]
fn rounds_avx512vl<const ROUNDS: usize>(_: Avx512Vl, a: &mut [__m256i; 25]) {
    // SAFETY: the token proves support for AVX2, AVX-512F and AVX-512VL.
    unsafe { rounds_avx512vl_unchecked::<ROUNDS>(a) }
}

/// Keccak-p[1600, `ROUNDS`] on four states.
///
/// The transposed lanes and the staging words are wiped once before
/// returning; the rounds' column parities, `theta` offsets and `rho`/`pi`
/// lanes, like every other value that lives only in registers and compiler
/// spill slots, are out of Rust's reach and are not wiped.
#[target_feature(enable = "avx2")]
fn permute4_avx2_unchecked<const ROUNDS: usize>(
    mut states: [&mut [u64; 25]; 4],
    avx512vl: Option<Avx512Vl>,
) {
    const { assert!(ROUNDS <= 24) };
    let mut a = [_mm256_setzero_si256(); 25];
    let (blocks, [last]) = a.as_chunks_mut::<4>() else {
        unreachable!("25 lanes are six blocks of four and one more");
    };
    for (j, block) in blocks.iter_mut().enumerate() {
        // Loaded straight from the states: an `each_ref().map` of the rows
        // stayed out of line at opt-level `z` and `s` and returned copies of
        // the state words through memory.
        let [s0, s1, s2, s3] = &states;
        *block = transpose_words([
            load_words(&s0.as_chunks::<4>().0[j]),
            load_words(&s1.as_chunks::<4>().0[j]),
            load_words(&s2.as_chunks::<4>().0[j]),
            load_words(&s3.as_chunks::<4>().0[j]),
        ]);
    }
    *last = _mm256_setr_epi64x(
        states[0][24] as i64,
        states[1][24] as i64,
        states[2][24] as i64,
        states[3][24] as i64,
    );

    if let Some(token) = avx512vl {
        rounds_avx512vl::<ROUNDS>(token, &mut a);
    } else {
        let bytes = ByteRotations::new();
        macro_rules! rotate {
            ($v:expr, $n:expr) => {
                rotl!($v, $n, bytes)
            };
        }
        for &rc in &RC[24 - ROUNDS..] {
            round!(a, rc, rotate);
        }
    }

    let (blocks, [last]) = a.as_chunks::<4>() else {
        unreachable!("25 lanes are six blocks of four and one more");
    };
    for (j, block) in blocks.iter().enumerate() {
        for (state, row) in states.iter_mut().zip(&transpose_words(*block)) {
            store_words(&mut state.as_chunks_mut::<4>().0[j], *row);
        }
    }
    let mut words = [0; 4];
    store_words(&mut words, *last);
    for (state, word) in states.iter_mut().zip(&words) {
        state[24] = *word;
    }
    // The working copies hold the (possibly secret) states.
    a.zeroize();
    words.zeroize();
}

/// [`permute4_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn permute4_avx2<const ROUNDS: usize>(
    _: Avx2,
    states: [&mut [u64; 25]; 4],
    avx512vl: Option<Avx512Vl>,
) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { permute4_avx2_unchecked::<ROUNDS>(states, avx512vl) }
}

/// The kernels for one state, in order of preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Single {
    /// One lane per vector, with AVX-512VL rotates and ternary logic.
    Avx512Vl(Avx512Vl),
    /// The portable permutation with BMI1 and BMI2.
    Bmi(Bmi),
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
        let avx512vl = Avx2::new().and_then(Avx2::avx512vl).map(Self::Avx512Vl);
        avx512vl
            .into_iter()
            .chain(Bmi::new().map(Self::Bmi))
            .collect()
    }

    /// Keccak-p[1600, `ROUNDS`] on one state, in place.
    #[inline]
    pub(super) fn permute<const ROUNDS: usize>(self, state: &mut [u64; 25]) {
        match self {
            Self::Avx512Vl(token) => permute1_avx512vl::<ROUNDS>(token, state),
            Self::Bmi(token) => permute1_bmi::<ROUNDS>(token, state),
        }
    }
}

/// Keccak-p[1600, `ROUNDS`] on one state, lane `i` in the low word of vector
/// `i`.
///
/// Every index is a constant, so the vectors only live in registers and
/// compiler spill slots, which Rust cannot reliably wipe; a wipe would only
/// force them into memory.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn permute1_avx512vl_unchecked<const ROUNDS: usize>(state: &mut [u64; 25]) {
    // An array literal: filling a zeroed array left five lanes in it on the
    // stack at opt-level `z`.
    macro_rules! load {
        ($($i:literal)*) => {
            [$(_mm256_setr_epi64x(state[$i] as i64, 0, 0, 0)),*]
        };
    }
    let mut a = load!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24);
    for &rc in const { round_constants::<ROUNDS>() } {
        round!(a, rc, rotl_avx512vl);
    }
    unroll5!(Y, {
        unroll5!(X, {
            state[X + 5 * Y] = _mm256_extract_epi64::<0>(a[X + 5 * Y]) as u64;
        });
    });
}

/// [`permute1_avx512vl_unchecked`], safe to call with an [`Avx512Vl`] token.
#[inline(always)]
fn permute1_avx512vl<const ROUNDS: usize>(_: Avx512Vl, state: &mut [u64; 25]) {
    // SAFETY: the token proves support for AVX2, AVX-512F and AVX-512VL.
    unsafe { permute1_avx512vl_unchecked::<ROUNDS>(state) }
}

/// [`keccak_soft::permute`] compiled with BMI1 and BMI2.
#[target_feature(enable = "bmi1,bmi2")]
fn permute1_bmi_unchecked<const ROUNDS: usize>(state: &mut [u64; 25]) {
    keccak_soft::permute_inline::<ROUNDS>(state);
}

/// [`permute1_bmi_unchecked`], safe to call with a [`Bmi`] token.
#[inline(always)]
fn permute1_bmi<const ROUNDS: usize>(_: Bmi, state: &mut [u64; 25]) {
    // SAFETY: a `Bmi` token exists only after detection of `bmi1` and
    // `bmi2`, the features the kernel is compiled for.
    unsafe { permute1_bmi_unchecked::<ROUNDS>(state) }
}
