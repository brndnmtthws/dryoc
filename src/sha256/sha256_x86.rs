//! SHA-256 compression with the x86 SHA extensions.
//!
//! `sha256rnds2` runs two rounds on a state split into the vectors `abef` and
//! `cdgh` (named from the high word down), and `sha256msg1` and `sha256msg2`
//! compute four words of the message schedule.
//!
//! Zeroization: the state and schedule vectors are locals of straight-line
//! code, so they only live in registers and compiler spill slots, which Rust
//! cannot reliably wipe. Control flow depends only on the number of blocks.

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

use crate::sha2::sha2_soft::K32;
use crate::x86::Sha;

/// Loads 16 bytes as a vector.
#[inline]
#[target_feature(enable = "sse2")]
fn load(bytes: &[u8; 16]) -> __m128i {
    // SAFETY: `bytes` is a valid reference to exactly 16 readable bytes;
    // `_mm_loadu_si128` has no alignment requirement.
    unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) }
}

/// Loads four words as a vector, word 0 in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
fn load_words(words: &[u32; 4]) -> __m128i {
    // SAFETY: `words` is a valid reference to exactly 16 readable bytes;
    // `_mm_loadu_si128` has no alignment requirement.
    unsafe { _mm_loadu_si128(words.as_ptr().cast()) }
}

/// Stores a vector as four words, lane 0 in word 0.
#[inline]
#[target_feature(enable = "sse2")]
fn store_words(words: &mut [u32; 4], v: __m128i) {
    // SAFETY: `words` is a valid exclusive reference to exactly 16 writable
    // bytes; `_mm_storeu_si128` has no alignment requirement.
    unsafe { _mm_storeu_si128(words.as_mut_ptr().cast(), v) }
}

/// Compresses `blocks` into `state`.
#[target_feature(enable = "sha,sse4.1")]
fn compress_unchecked(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let k = K32.as_chunks::<4>().0;
    let big_endian = _mm_set_epi64x(0x0c0d0e0f_08090a0b, 0x04050607_00010203);

    let [dcba, hgfe] = state.as_chunks_mut::<4>().0 else {
        unreachable!("eight words are two vectors")
    };
    // Words named from the high lane down.
    let cdab = _mm_shuffle_epi32::<0xb1>(load_words(dcba));
    let efgh = _mm_shuffle_epi32::<0x1b>(load_words(hgfe));
    let mut abef = _mm_alignr_epi8::<8>(cdab, efgh);
    let mut cdgh = _mm_blend_epi16::<0xf0>(efgh, cdab);

    for block in blocks {
        let (abef_in, cdgh_in) = (abef, cdgh);
        // Rounds `4 * $i` to `4 * $i + 3`, on the schedule words `$w`.
        macro_rules! rounds4 {
            ($i:literal, $w:ident) => {
                let wk = _mm_add_epi32($w, load_words(&k[$i]));
                cdgh = _mm_sha256rnds2_epu32(cdgh, abef, wk);
                abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0e>(wk));
            };
        }
        // Replaces the oldest four schedule words, `$w0`, with the next four:
        // `w[t - 16] + s0(w[t - 15]) + w[t - 7] + s1(w[t - 2])`.
        macro_rules! schedule4 {
            ($i:literal, $w0:ident, $w1:ident, $w2:ident, $w3:ident) => {
                $w0 = _mm_sha256msg2_epu32(
                    _mm_add_epi32(
                        _mm_sha256msg1_epu32($w0, $w1),
                        _mm_alignr_epi8::<4>($w3, $w2),
                    ),
                    $w3,
                );
                rounds4!($i, $w0);
            };
        }
        let bytes = block.as_chunks::<16>().0;
        let mut w0 = _mm_shuffle_epi8(load(&bytes[0]), big_endian);
        rounds4!(0, w0);
        let mut w1 = _mm_shuffle_epi8(load(&bytes[1]), big_endian);
        rounds4!(1, w1);
        let mut w2 = _mm_shuffle_epi8(load(&bytes[2]), big_endian);
        rounds4!(2, w2);
        let mut w3 = _mm_shuffle_epi8(load(&bytes[3]), big_endian);
        rounds4!(3, w3);
        schedule4!(4, w0, w1, w2, w3);
        schedule4!(5, w1, w2, w3, w0);
        schedule4!(6, w2, w3, w0, w1);
        schedule4!(7, w3, w0, w1, w2);
        schedule4!(8, w0, w1, w2, w3);
        schedule4!(9, w1, w2, w3, w0);
        schedule4!(10, w2, w3, w0, w1);
        schedule4!(11, w3, w0, w1, w2);
        schedule4!(12, w0, w1, w2, w3);
        schedule4!(13, w1, w2, w3, w0);
        schedule4!(14, w2, w3, w0, w1);
        schedule4!(15, w3, w0, w1, w2);
        abef = _mm_add_epi32(abef, abef_in);
        cdgh = _mm_add_epi32(cdgh, cdgh_in);
    }

    let feba = _mm_shuffle_epi32::<0x1b>(abef);
    let dchg = _mm_shuffle_epi32::<0xb1>(cdgh);
    store_words(dcba, _mm_blend_epi16::<0xf0>(feba, dchg));
    store_words(hgfe, _mm_alignr_epi8::<8>(dchg, feba));
}

/// [`compress_unchecked`], safe to call with a [`Sha`] token.
#[inline(always)]
pub(super) fn compress(_: Sha, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: a `Sha` token exists only after detection of `sha` and
    // `sse4.1`, the features the kernel is compiled for.
    unsafe { compress_unchecked(state, blocks) }
}
