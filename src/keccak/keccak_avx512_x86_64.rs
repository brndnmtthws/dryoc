//! Keccak-p\[1600\] with AVX-512: one state in the low halves of `xmm` vectors
//! and four in `ymm` vectors (both AVX-512VL), and eight in `zmm` vectors.
//! AVX-512 adds word rotates, ternary logic for chi and column parity, and 16
//! more vector registers. The round, and the loads and kernel bodies for four
//! states, are those of `keccak_x86_64.rs`.

use core::arch::x86_64::{
    __m256i, _mm_cvtsi64_si128, _mm_cvtsi128_si64, _mm_rol_epi64, _mm_set1_epi64x,
    _mm_setzero_si128, _mm_ternarylogic_epi64, _mm_xor_si128, _mm256_add_epi64,
    _mm256_extract_epi64, _mm256_permute2x128_si256, _mm256_rol_epi64, _mm256_set1_epi64x,
    _mm256_setr_epi64x, _mm256_setzero_si256, _mm256_ternarylogic_epi64, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi64, _mm256_xor_si256, _mm512_add_epi64, _mm512_castsi256_si512,
    _mm512_castsi512_si256, _mm512_extracti64x4_epi64, _mm512_inserti64x4,
    _mm512_permutex2var_epi64, _mm512_rol_epi64, _mm512_set1_epi64, _mm512_setr_epi64,
    _mm512_setzero_si512, _mm512_shuffle_i64x2, _mm512_ternarylogic_epi64, _mm512_unpackhi_epi64,
    _mm512_unpacklo_epi64, _mm512_xor_si512,
};

use super::{DOMAIN_SHAKE, RATE_256, RC, RHO, ROUNDS_FULL, round_constants};
use crate::x86_64::{Avx512Vl, load_words, store_words};

/// `rounds!` on the vectors of an AVX-512 width, with its XOR, ternary-logic
/// (the tables are `a ^ b ^ c` and `a ^ (!b & c)`), rotate and broadcast
/// intrinsics.
macro_rules! rounds_evex {
    ($a:ident, $rc:expr, $xor_epi:ident, $ternarylogic:ident, $rol:ident, $set1:ident) => {{
        macro_rules! xor {
            ($x: expr,$y: expr) => {
                $xor_epi($x, $y)
            };
        }
        macro_rules! xor3 {
            ($x: expr,$y: expr,$z: expr) => {
                $ternarylogic::<0x96>($x, $y, $z)
            };
        }
        macro_rules! chi {
            ($x: expr,$y: expr,$z: expr) => {
                $ternarylogic::<0xD2>($x, $y, $z)
            };
        }
        macro_rules! rotl {
            ($v: expr,$n: expr) => {
                $rol::<{ $n as i32 }>($v)
            };
        }
        macro_rules! splat {
            ($word: expr) => {
                $set1($word as i64)
            };
        }
        rounds!($a, $rc, xor, xor3, chi, rotl, splat);
    }};
}

/// `rounds!` on `xmm` vectors with AVX-512VL.
macro_rules! rounds_xmm {
    ($a:ident, $rc:expr) => {
        rounds_evex!(
            $a,
            $rc,
            _mm_xor_si128,
            _mm_ternarylogic_epi64,
            _mm_rol_epi64,
            _mm_set1_epi64x
        )
    };
}

/// `rounds!` on `ymm` vectors with AVX-512VL.
macro_rules! rounds_ymm {
    ($a:ident, $rc:expr) => {
        rounds_evex!(
            $a,
            $rc,
            _mm256_xor_si256,
            _mm256_ternarylogic_epi64,
            _mm256_rol_epi64,
            _mm256_set1_epi64x
        )
    };
}

/// `rounds!` on `zmm` vectors.
macro_rules! rounds_zmm {
    ($a:ident, $rc:expr) => {
        rounds_evex!(
            $a,
            $rc,
            _mm512_xor_si512,
            _mm512_ternarylogic_epi64,
            _mm512_rol_epi64,
            _mm512_set1_epi64
        )
    };
}

/// The array each word of a `zmm` lane vector belongs to, an order that
/// saves `load_words_x8!` a shuffle; its own inverse.
const ORDER: [usize; 8] = [0, 1, 4, 5, 2, 3, 6, 7];

/// Words `$k..$k + 4` (`$k` a multiple of 4) of the eight arrays of words
/// `$s`, one vector per word in [`ORDER`]. Half vectors are loaded, because
/// inserting one from memory, unlike moving it between vectors, does not
/// take the one port that shuffles `zmm` vectors on Intel CPUs.
macro_rules! load_words_x8 {
    ($s:ident, $k:expr) => {{
        macro_rules! halves {
            ($i: literal,$j: literal) => {
                _mm512_inserti64x4::<1>(
                    _mm512_castsi256_si512(load_words(&$s[$i].as_chunks::<4>().0[$k / 4])),
                    load_words(&$s[$j].as_chunks::<4>().0[$k / 4]),
                )
            };
        }
        let (p0, p1, p2, p3) = (halves!(0, 4), halves!(1, 5), halves!(2, 6), halves!(3, 7));
        let (even0, odd0) = (_mm512_unpacklo_epi64(p0, p1), _mm512_unpackhi_epi64(p0, p1));
        let (even1, odd1) = (_mm512_unpacklo_epi64(p2, p3), _mm512_unpackhi_epi64(p2, p3));
        // `0x88` picks 128-bit lanes 0 and 2 of both operands, `0xDD` lanes
        // 1 and 3.
        [
            _mm512_shuffle_i64x2::<0x88>(even0, even1),
            _mm512_shuffle_i64x2::<0x88>(odd0, odd1),
            _mm512_shuffle_i64x2::<0xDD>(even0, even1),
            _mm512_shuffle_i64x2::<0xDD>(odd0, odd1),
        ]
    }};
}

/// Word `$k` of the eight arrays of words `$s` as one vector, in [`ORDER`].
macro_rules! gather_x8 {
    ($s:ident, $k:expr) => {
        _mm512_setr_epi64(
            $s[ORDER[0]][$k] as i64,
            $s[ORDER[1]][$k] as i64,
            $s[ORDER[2]][$k] as i64,
            $s[ORDER[3]][$k] as i64,
            $s[ORDER[4]][$k] as i64,
            $s[ORDER[5]][$k] as i64,
            $s[ORDER[6]][$k] as i64,
            $s[ORDER[7]][$k] as i64,
        )
    };
}

/// The inverse of `load_words_x8!`'s shuffles: the four words of arrays `i`
/// and `i + 4` in the halves of vector `i`.
macro_rules! unzip_x8 {
    ($v0:expr, $v1:expr, $v2:expr, $v3:expr) => {{
        let low = _mm512_setr_epi64(0, 1, 8, 9, 2, 3, 10, 11);
        let high = _mm512_setr_epi64(4, 5, 12, 13, 6, 7, 14, 15);
        let (even0, odd0) = (
            _mm512_unpacklo_epi64($v0, $v1),
            _mm512_unpackhi_epi64($v0, $v1),
        );
        let (even1, odd1) = (
            _mm512_unpacklo_epi64($v2, $v3),
            _mm512_unpackhi_epi64($v2, $v3),
        );
        [
            _mm512_permutex2var_epi64(even0, low, even1),
            _mm512_permutex2var_epi64(odd0, low, odd1),
            _mm512_permutex2var_epi64(even0, high, even1),
            _mm512_permutex2var_epi64(odd0, high, odd1),
        ]
    }};
}

/// Array `$i`'s word of the lane vector `$v`, for a constant `$i < 8`.
macro_rules! word512 {
    ($v:expr, $i:expr) => {
        if ORDER[$i] < 4 {
            word256!(_mm512_castsi512_si256($v), ORDER[$i] % 4)
        } else {
            word256!(_mm512_extracti64x4_epi64::<1>($v), ORDER[$i] % 4)
        }
    };
}

#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn permute1_avx512vl_unchecked<const ROUNDS: usize>(state: &mut [u64; 25]) {
    const { assert!(ROUNDS.is_multiple_of(2)) };
    let mut a = [_mm_setzero_si128(); 25];
    unroll5!(Y, {
        unroll5!(X, {
            a[X + 5 * Y] = _mm_cvtsi64_si128(state[X + 5 * Y] as i64);
        });
    });
    rounds_xmm!(a, round_constants::<ROUNDS>());
    unroll5!(Y, {
        unroll5!(X, {
            state[X + 5 * Y] = _mm_cvtsi128_si64(a[X + 5 * Y]) as u64;
        });
    });
}

/// [`permute1_avx512vl_unchecked`], safe to call with an [`Avx512Vl`] token.
#[inline(always)]
pub(super) fn permute1_avx512vl<const ROUNDS: usize>(_: Avx512Vl, state: &mut [u64; 25]) {
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernel is compiled for.
    unsafe { permute1_avx512vl_unchecked::<ROUNDS>(state) }
}

#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn permute4_avx512vl_unchecked<const ROUNDS: usize>(mut states: [Option<&mut [u64; 25]>; 4]) {
    permute4_body!(states, ROUNDS, rounds_ymm);
}

/// [`permute4_avx512vl_unchecked`], safe to call with an [`Avx512Vl`] token.
#[inline(always)]
pub(super) fn permute4_avx512vl<const ROUNDS: usize>(
    _: Avx512Vl,
    states: [Option<&mut [u64; 25]>; 4],
) {
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernel is compiled for.
    unsafe { permute4_avx512vl_unchecked::<ROUNDS>(states) }
}

/// Keccak-p[1600, `ROUNDS`] on up to eight states: `permute4_body!` with
/// `zmm` vectors.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn permute8_unchecked<const ROUNDS: usize>(mut states: [Option<&mut [u64; 25]>; 8]) {
    const { assert!(ROUNDS.is_multiple_of(2)) };
    let mut a = [_mm512_setzero_si512(); 25];
    {
        let zero = &[0; 25];
        let s: [&[u64; 25]; 8] = states.each_ref().map(|s| s.as_deref().unwrap_or(zero));
        each!(K in [0 4 8 12 16 20] {
            [a[K], a[K + 1], a[K + 2], a[K + 3]] = load_words_x8!(s, K);
        });
        a[24] = gather_x8!(s, 24);
    }
    rounds_zmm!(a, round_constants::<ROUNDS>());
    each!(K in [0 4 8 12 16 20] {
        [a[K], a[K + 1], a[K + 2], a[K + 3]] = unzip_x8!(a[K], a[K + 1], a[K + 2], a[K + 3]);
    });
    each!(I in [0 1 2 3 4 5 6 7] {
        if let Some(state) = &mut states[I] {
            each!(K in [0 4 8 12 16 20] {
                let four = &mut state.as_chunks_mut::<4>().0[K / 4];
                if I < 4 {
                    store_words(four, _mm512_castsi512_si256(a[K + I % 4]));
                } else {
                    store_words(four, _mm512_extracti64x4_epi64::<1>(a[K + I % 4]));
                }
            });
            state[24] = word512!(a[24], I);
        }
    });
}

/// [`permute8_unchecked`], safe to call with an [`Avx512Vl`] token.
#[inline(always)]
pub(super) fn permute8<const ROUNDS: usize>(_: Avx512Vl, states: [Option<&mut [u64; 25]>; 8]) {
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernel is compiled for.
    unsafe { permute8_unchecked::<ROUNDS>(states) }
}

#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn shake256_words4_avx512vl_unchecked<const W: usize>(blocks: &mut [[u64; W]], count: u8) {
    shake256_words4_body!(blocks, count, rounds_ymm);
}

/// [`shake256_words4_avx512vl_unchecked`], safe to call with an [`Avx512Vl`]
/// token.
#[inline(always)]
pub(super) fn shake256_words4_avx512vl<const W: usize>(
    _: Avx512Vl,
    blocks: &mut [[u64; W]],
    count: u8,
) {
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernel is compiled for.
    unsafe { shake256_words4_avx512vl_unchecked(blocks, count) }
}

/// `shake256_words4_body!` for up to eight blocks in `zmm` vectors.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn shake256_words8_unchecked<const W: usize>(blocks: &mut [[u64; W]], count: u8) {
    const { assert!(W == 8 || W == 10) };
    let mut w = [_mm512_setzero_si512(); W];
    macro_rules! splat {
        ($word:expr) => {
            _mm512_set1_epi64($word as i64)
        };
    }
    {
        let zero = &[0; W];
        let s: [&[u64; W]; 8] = core::array::from_fn(|i| blocks.get(i).unwrap_or(zero));
        each!(K in [0 4] {
            [w[K], w[K + 1], w[K + 2], w[K + 3]] = load_words_x8!(s, K);
        });
        each!(K in [8 9] {
            if K < W {
                w[K] = gather_x8!(s, K);
            }
        });
    }
    short_hashes!(
        w,
        count,
        _mm512_setzero_si512(),
        splat,
        _mm512_add_epi64,
        rounds_zmm
    );
    each!(I in [0 1 2 3 4 5 6 7] {
        if let Some(block) = blocks.get_mut(I) {
            block[W - 2] = word512!(w[W - 2], I);
            block[W - 1] = word512!(w[W - 1], I);
        }
    });
}

/// [`shake256_words8_unchecked`], safe to call with an [`Avx512Vl`] token.
#[inline(always)]
pub(super) fn shake256_words8<const W: usize>(_: Avx512Vl, blocks: &mut [[u64; W]], count: u8) {
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernel is compiled for.
    unsafe { shake256_words8_unchecked(blocks, count) }
}
