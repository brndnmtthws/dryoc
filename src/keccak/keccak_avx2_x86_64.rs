//! Keccak-p\[1600\] on four states in AVX2 `ymm` vectors, with the round, loads
//! and kernel bodies of `keccak_x86_64.rs`.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_andnot_si256, _mm256_extract_epi64, _mm256_or_si256,
    _mm256_permute2x128_si256, _mm256_set1_epi64x, _mm256_setr_epi8, _mm256_setr_epi64x,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi64, _mm256_srli_epi64,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi64, _mm256_xor_si256,
};

use super::{DOMAIN_SHAKE, RATE_256, RC, RHO, ROUNDS_FULL, round_constants};
use crate::x86_64::{Avx2, load_words, store_words};

/// `rounds!` on `ymm` vectors with AVX2.
macro_rules! rounds_avx2 {
    ($a:ident, $rc:expr) => {{
        // `vpshufb` tables (per 128-bit half) rotating every 64-bit word
        // left by 8 and by 56 bits.
        let rol8 = _mm256_setr_epi8(
            7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9,
            10, 11, 12, 13, 14,
        );
        let rol56 = _mm256_setr_epi8(
            1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0, 9, 10,
            11, 12, 13, 14, 15, 8,
        );
        macro_rules! xor3 {
            ($x: expr,$y: expr,$z: expr) => {
                _mm256_xor_si256(_mm256_xor_si256($x, $y), $z)
            };
        }
        macro_rules! chi {
            ($x: expr,$y: expr,$z: expr) => {
                _mm256_xor_si256($x, _mm256_andnot_si256($y, $z))
            };
        }
        // An addition for 1, a byte shuffle for 8 and 56, otherwise a pair
        // of shifts.
        macro_rules! rotl {
            ($v: expr,$n: expr) => {{
                let v = $v;
                match $n {
                    0 => v,
                    1 => _mm256_or_si256(_mm256_add_epi64(v, v), _mm256_srli_epi64::<63>(v)),
                    8 => _mm256_shuffle_epi8(v, rol8),
                    56 => _mm256_shuffle_epi8(v, rol56),
                    _ => _mm256_or_si256(
                        _mm256_slli_epi64::<{ $n as i32 }>(v),
                        _mm256_srli_epi64::<{ 64 - $n as i32 }>(v),
                    ),
                }
            }};
        }
        rounds!($a, $rc, xor256, xor3, chi, rotl, splat256);
    }};
}

macro_rules! xor256 {
    ($x:expr, $y:expr) => {
        _mm256_xor_si256($x, $y)
    };
}

/// Aligned like a `ymm` spill slot.
#[repr(align(32))]
struct Aligned32([u8; 32]);

/// Makes the enclosing function align its stack frame to 32 bytes. LLVM
/// decides that before register allocation, so without a local that needs
/// it the `ymm` spill slots are only 16-byte aligned. Depending on the
/// caller's stack pointer, every other slot then crosses a cache line, and
/// the AVX2 rounds, which spill about 40 vectors each, take up to half as
/// long again on Zen 3 and Zen 4. The local holds no lane.
macro_rules! align_spill_slots {
    () => {
        core::hint::black_box(&mut Aligned32([0; 32]).0);
    };
}

#[target_feature(enable = "avx2")]
fn permute4_avx2_unchecked<const ROUNDS: usize>(mut states: [Option<&mut [u64; 25]>; 4]) {
    align_spill_slots!();
    permute4_body!(states, ROUNDS, rounds_avx2);
}

/// [`permute4_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
pub(super) fn permute4_avx2<const ROUNDS: usize>(_: Avx2, states: [Option<&mut [u64; 25]>; 4]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`, the
    // feature the kernel is compiled for.
    unsafe { permute4_avx2_unchecked::<ROUNDS>(states) }
}

#[target_feature(enable = "avx2")]
fn shake256_words4_avx2_unchecked<const W: usize>(blocks: &mut [[u64; W]], count: u8) {
    align_spill_slots!();
    shake256_words4_body!(blocks, count, rounds_avx2);
}

/// [`shake256_words4_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
pub(super) fn shake256_words4_avx2<const W: usize>(_: Avx2, blocks: &mut [[u64; W]], count: u8) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`, the
    // feature the kernel is compiled for.
    unsafe { shake256_words4_avx2_unchecked(blocks, count) }
}
