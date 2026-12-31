//! SHA-256 compression with the x86 SHA extensions.
//!
//! `sha256rnds2` runs two rounds on a state split into the vectors `abef` and
//! `cdgh` (named from the high word down), and `sha256msg1` and `sha256msg2`
//! compute four words of the message schedule.
//!
//! Zeroization: the state and schedule vectors only go through inlined
//! helpers, so they live in registers and compiler spill slots, which Rust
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

/// The state as `sha256rnds2` takes it.
#[derive(Clone, Copy)]
struct Split {
    abef: __m128i,
    cdgh: __m128i,
}

impl Split {
    #[inline]
    #[target_feature(enable = "sha,sse4.1")]
    fn new(state: &[u32; 8]) -> Self {
        let words = state.as_chunks::<4>().0;
        // Words named from the high lane down.
        let cdab = _mm_shuffle_epi32::<0xb1>(load_words(&words[0]));
        let efgh = _mm_shuffle_epi32::<0x1b>(load_words(&words[1]));
        Self {
            abef: _mm_alignr_epi8::<8>(cdab, efgh),
            cdgh: _mm_blend_epi16::<0xf0>(efgh, cdab),
        }
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1")]
    fn store(self, state: &mut [u32; 8]) {
        let words = state.as_chunks_mut::<4>().0;
        let feba = _mm_shuffle_epi32::<0x1b>(self.abef);
        let dchg = _mm_shuffle_epi32::<0xb1>(self.cdgh);
        store_words(&mut words[0], _mm_blend_epi16::<0xf0>(feba, dchg));
        store_words(&mut words[1], _mm_alignr_epi8::<8>(dchg, feba));
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1")]
    fn add(self, other: Self) -> Self {
        Self {
            abef: _mm_add_epi32(self.abef, other.abef),
            cdgh: _mm_add_epi32(self.cdgh, other.cdgh),
        }
    }

    /// Four rounds on the schedule words `w` with the round constants `k`.
    #[inline]
    #[target_feature(enable = "sha,sse4.1")]
    fn rounds4(&mut self, w: __m128i, k: &[u32; 4]) {
        let wk = _mm_add_epi32(w, load_words(k));
        self.cdgh = _mm_sha256rnds2_epu32(self.cdgh, self.abef, wk);
        self.abef = _mm_sha256rnds2_epu32(self.abef, self.cdgh, _mm_shuffle_epi32::<0x0e>(wk));
    }
}

/// The first sixteen schedule words: `block` in big-endian words.
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn block_words(block: &[u8; 64]) -> [__m128i; 4] {
    let big_endian = _mm_set_epi64x(0x0c0d0e0f_08090a0b, 0x04050607_00010203);
    let bytes = block.as_chunks::<16>().0;
    [
        _mm_shuffle_epi8(load(&bytes[0]), big_endian),
        _mm_shuffle_epi8(load(&bytes[1]), big_endian),
        _mm_shuffle_epi8(load(&bytes[2]), big_endian),
        _mm_shuffle_epi8(load(&bytes[3]), big_endian),
    ]
}

/// The next four schedule words from the last sixteen, `w0` the oldest:
/// `w[t - 16] + s0(w[t - 15]) + w[t - 7] + s1(w[t - 2])`.
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn schedule4(w0: __m128i, w1: __m128i, w2: __m128i, w3: __m128i) -> __m128i {
    _mm_sha256msg2_epu32(
        _mm_add_epi32(_mm_sha256msg1_epu32(w0, w1), _mm_alignr_epi8::<4>(w3, w2)),
        w3,
    )
}

/// The 64 rounds and the feed-forward on each of `N` states. Two states take
/// little longer than one: `sha256rnds2` has a latency of several cycles and
/// each of its results waits for the previous one.
#[inline]
#[target_feature(enable = "sha,sse4.1")]
fn rounds<const N: usize>(states: [Split; N], blocks: [&[u8; 64]; N]) -> [Split; N] {
    let k = K32.as_chunks::<4>().0;
    let mut s = states;
    let mut w = [[_mm_setzero_si128(); 4]; N];
    for (w, block) in w.iter_mut().zip(blocks) {
        *w = block_words(block);
    }
    // Written out: the indices must be constants for the vectors to stay in
    // registers.
    macro_rules! group {
        ($i:literal) => {
            for (s, w) in s.iter_mut().zip(&mut w) {
                if $i >= 4 {
                    w[$i % 4] = schedule4(
                        w[$i % 4],
                        w[($i + 1) % 4],
                        w[($i + 2) % 4],
                        w[($i + 3) % 4],
                    );
                }
                s.rounds4(w[$i % 4], &k[$i]);
            }
        };
    }
    group!(0);
    group!(1);
    group!(2);
    group!(3);
    group!(4);
    group!(5);
    group!(6);
    group!(7);
    group!(8);
    group!(9);
    group!(10);
    group!(11);
    group!(12);
    group!(13);
    group!(14);
    group!(15);
    for (s, input) in s.iter_mut().zip(&states) {
        *s = s.add(*input);
    }
    s
}

/// Compresses `blocks` into `state`.
#[target_feature(enable = "sha,sse4.1")]
fn compress_unchecked(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let mut split = [Split::new(state)];
    for block in blocks {
        split = rounds(split, [block]);
    }
    split[0].store(state);
}

/// Compresses `a` into `state_a` and `b` into `state_b`, interleaved.
#[target_feature(enable = "sha,sse4.1")]
fn compress2_unchecked(state_a: &mut [u32; 8], a: &[u8; 64], state_b: &mut [u32; 8], b: &[u8; 64]) {
    let [split_a, split_b] = rounds([Split::new(state_a), Split::new(state_b)], [a, b]);
    split_a.store(state_a);
    split_b.store(state_b);
}

/// [`compress_unchecked`], safe to call with a [`Sha`] token.
#[inline(always)]
pub(super) fn compress(_: Sha, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: a `Sha` token exists only after detection of `sha` and
    // `sse4.1`, the features the kernel is compiled for.
    unsafe { compress_unchecked(state, blocks) }
}

/// [`compress2_unchecked`], safe to call with a [`Sha`] token.
#[inline(always)]
pub(super) fn compress2(
    _: Sha,
    state_a: &mut [u32; 8],
    a: &[u8; 64],
    state_b: &mut [u32; 8],
    b: &[u8; 64],
) {
    // SAFETY: as in `compress`.
    unsafe { compress2_unchecked(state_a, a, state_b, b) }
}
