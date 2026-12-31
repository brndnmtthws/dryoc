//! AVX2 ML-KEM polynomial arithmetic, sampling and encoding, and an AVX-512
//! rejection sampler.
//!
//! A polynomial is sixteen vectors of sixteen 16-bit coefficients, vector
//! `i` holding coefficients `16 * i .. 16 * i + 16`. Each lane computes the
//! portable code's formulas: the Montgomery product is `hi(x * zeta) -
//! hi(lo(x * zeta * q^-1) * q)` from `vpmullw`/`vpmulhw` (with `zeta * q^-1`
//! precomputed), and the Barrett quotient is `vpmulhw` by the multiplier
//! followed by an arithmetic shift of 10, so every coefficient matches
//! `mlkem_soft.rs` exactly.
//!
//! Each NTT runs in two register-resident passes over memory. The layers
//! of span 128, 64 and 32 pair whole vectors and only combine vectors of
//! the same parity, so they run on the eight even and then the eight odd
//! vectors. The layers of span 16, 8, 4 and 2 stay within one pair of
//! vectors (32 coefficients): 2x2 transposes of 128-, 64- and 32-bit
//! blocks between the two vectors bring the butterfly partners into
//! matching lanes, with per-lane twiddle tables laid out to match, and the
//! same transposes (each is its own inverse) restore the natural order
//! before the pair is stored. The base multiplication adds up 32-bit products
//! of neighbouring coefficients (`vpmaddwd`) and reduces once per
//! coefficient. No layout leaks out of an operation, and control flow and
//! memory access are independent of the data except in the rejection
//! samplers, whose input is public.
//!
//! Zeroization: the kernels work in place on the caller's polynomials, which
//! [`super`] keeps in `Zeroizing` buffers or wipes explicitly when they hold
//! secrets. The vectors of a pass live in registers and in the few spill
//! slots the compiler adds (see [`ntt_avx2_unchecked`]). Rust cannot reliably
//! wipe those, and wiping them would force the values into memory, so the
//! kernels add no wipes of their own.

use core::arch::x86_64::{
    __m256i, _mm_blend_epi16, _mm_cvtsi128_si32, _mm_shuffle_epi8, _mm256_add_epi8,
    _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256, _mm256_andnot_si256, _mm256_blend_epi16,
    _mm256_blend_epi32, _mm256_castsi128_si256, _mm256_castsi256_si128, _mm256_cmpeq_epi16,
    _mm256_cmpgt_epi16, _mm256_cvtepi8_epi16, _mm256_extract_epi64, _mm256_extracti128_si256,
    _mm256_inserti128_si256, _mm256_madd_epi16, _mm256_maddubs_epi16, _mm256_min_epu16,
    _mm256_movemask_epi8, _mm256_mulhi_epi16, _mm256_mulhrs_epi16, _mm256_mullo_epi16,
    _mm256_or_si256, _mm256_packs_epi16, _mm256_packus_epi16, _mm256_permute2x128_si256,
    _mm256_permute4x64_epi64, _mm256_permutevar8x32_epi32, _mm256_set1_epi8, _mm256_set1_epi16,
    _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_setr_epi8, _mm256_setr_epi32,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi16, _mm256_slli_epi32,
    _mm256_slli_epi64, _mm256_sllv_epi32, _mm256_srai_epi16, _mm256_srli_epi16, _mm256_srli_epi32,
    _mm256_srli_epi64, _mm256_sub_epi8, _mm256_sub_epi16, _mm256_testz_si256, _mm256_unpackhi_epi8,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi8, _mm256_unpacklo_epi64, _mm512_and_si512,
    _mm512_mask_cmplt_epu16_mask, _mm512_mask_srli_epi16, _mm512_maskz_compress_epi16,
    _mm512_permutexvar_epi8, _mm512_set1_epi16,
};

use super::mlkem_soft::{BARRETT_V, INVNTT_F, QINV, R2, ZETAS};
use super::{N, POLYBYTES, Poly, Q, REJ_COMPRESS, REJ_COUNT};
use crate::x86_64::{
    Avx2, Avx512Vbmi2, load, load_i16s, load_part512, load128, load512, store, store_i16s,
    store_part_i16s512, store128, store128_i16s,
};

/// The kernels the running CPU has been verified to support: the tokens for
/// the CPU features they are compiled for are what makes the operations
/// safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Kernel {
    /// AVX2: sixteen 16-bit lanes per `ymm` register.
    avx2: Avx2,
    /// The AVX-512 rejection sampler.
    vbmi2: Option<Avx512Vbmi2>,
}

/// The best kernels the running CPU supports.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    Avx2::new().map(|avx2| Kernel {
        avx2,
        vbmi2: Avx512Vbmi2::new(),
    })
}

impl Kernel {
    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Kernel> {
        let mut kernels = alloc::vec::Vec::new();
        if let Some(kernel) = detect() {
            if kernel.vbmi2.is_some() {
                kernels.push(Kernel {
                    vbmi2: None,
                    ..kernel
                });
            }
            kernels.push(kernel);
        }
        kernels
    }

    /// [`super::mlkem_soft::ntt`].
    #[inline]
    pub(super) fn ntt(self, r: &mut Poly) {
        ntt_avx2(self.avx2, r);
    }

    /// [`super::mlkem_soft::invntt_tomont`].
    #[inline]
    pub(super) fn invntt_tomont(self, r: &mut Poly) {
        invntt_tomont_avx2(self.avx2, r);
    }

    /// [`super::mlkem_soft::basemul_acc`] of every row `a[i]` with `b` into
    /// `r[i]`, forming `b`'s share of the products once.
    #[inline]
    pub(super) fn basemul_rows<const K: usize, const R: usize>(
        self,
        r: [&mut Poly; R],
        a: [&[Poly; K]; R],
        b: &[Poly; K],
    ) {
        basemul_rows_avx2(self.avx2, r, a, b);
    }

    /// `super::poly_reduce`.
    #[inline]
    pub(super) fn reduce(self, r: &mut Poly) {
        add_reduce_avx2(self.avx2, r, []);
    }

    /// `super::poly_add_assign` of each of `addends`, then
    /// `super::poly_reduce`.
    #[inline]
    pub(super) fn add_reduce<const M: usize>(self, r: &mut Poly, addends: [&Poly; M]) {
        add_reduce_avx2(self.avx2, r, addends);
    }

    /// `super::poly_tomont`, `super::poly_add_assign` of `a`, then
    /// `super::poly_reduce`.
    #[inline]
    pub(super) fn tomont_add_reduce(self, r: &mut Poly, a: &Poly) {
        tomont_add_reduce_avx2(self.avx2, r, a);
    }

    /// `super::cbd2_poly`.
    #[inline]
    pub(super) fn cbd2(self, r: &mut Poly, bytes: &[u8; 128]) {
        cbd2_avx2(self.avx2, r, bytes);
    }

    /// `super::encode12`.
    #[inline]
    pub(super) fn encode12(self, bytes: &mut [u8; POLYBYTES], a: &Poly) {
        encode12_avx2(self.avx2, bytes, a);
    }

    /// `super::decode12`.
    #[inline]
    pub(super) fn decode12(self, r: &mut Poly, bytes: &[u8; POLYBYTES]) -> bool {
        decode12_avx2(self.avx2, r, bytes)
    }

    /// `super::compress_u`.
    #[inline]
    pub(super) fn compress10(self, bytes: &mut [[u8; 20]], rows: &[[i16; 16]]) {
        compress10_avx2(self.avx2, bytes, rows);
    }

    /// `super::decompress_u`.
    #[inline]
    pub(super) fn decompress10(self, rows: &mut [[i16; 16]], bytes: &[[u8; 20]]) {
        decompress10_avx2(self.avx2, rows, bytes);
    }

    /// `super::compress_v`.
    #[inline]
    pub(super) fn compress4(self, bytes: &mut [u8; 128], a: &Poly) {
        compress4_avx2(self.avx2, bytes, a);
    }

    /// `super::decompress_v`.
    #[inline]
    pub(super) fn decompress4(self, r: &mut Poly, bytes: &[u8; 128]) {
        decompress4_avx2(self.avx2, r, bytes);
    }

    /// `super::poly_from_msg`.
    #[inline]
    pub(super) fn poly_from_msg(self, r: &mut Poly, m: &[u8; 32]) {
        poly_from_msg_avx2(self.avx2, r, m);
    }

    /// `super::poly_to_msg` of a Barrett-reduced polynomial.
    #[inline]
    pub(super) fn poly_to_msg(self, m: &mut [u8; 32], a: &Poly) {
        poly_to_msg_avx2(self.avx2, m, a);
    }

    /// The leading part of `super::rej_uniform`, leaving the rest to the
    /// caller; returns the bytes consumed.
    #[inline]
    pub(super) fn rej_uniform(self, poly: &mut Poly, filled: &mut usize, bytes: &[u8]) -> usize {
        match self.vbmi2 {
            Some(token) => rej_uniform_avx512(token, poly, filled, bytes),
            None => rej_uniform_avx2(self.avx2, poly, filled, bytes),
        }
    }
}

/// `ZETAS[i] * q^-1 mod 2^16`, the low-product factor of each twiddle.
static ZETAS_QINV: [i16; 128] = {
    let mut table = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = ZETAS[i].wrapping_mul(QINV);
        i += 1;
    }
    table
};

/// Per-lane twiddle factors for one layer, one row per vector pair
/// `m in 0..8` (coefficients `32 * m .. 32 * m + 32`), with each factor's
/// `* q^-1` companion.
struct Twiddles {
    zeta: [[i16; 16]; 8],
    zeta_qinv: [[i16; 16]; 8],
}

impl Twiddles {
    /// The twiddles of the NTT layer (`inverse = false`) or inverse NTT
    /// layer (`inverse = true`) of butterfly span `len` in `{2, 4, 8}`, for
    /// the transposed layout that layer runs in: lanes `len * i ..
    /// len * i + len` of pair `m` belong to butterfly group `16 / len * m +
    /// i`, which uses `ZETAS[256 / len - 1 - group]` in the inverse NTT and
    /// `ZETAS[128 / len + group]` in the forward one, as in the portable
    /// loops.
    const fn layer(len: usize, inverse: bool) -> Self {
        let mut zeta = [[0i16; 16]; 8];
        let mut m = 0;
        while m < 8 {
            let mut lane = 0;
            while lane < 16 {
                let group = 16 / len * m + lane / len;
                zeta[m][lane] = if inverse {
                    ZETAS[256 / len - 1 - group]
                } else {
                    ZETAS[128 / len + group]
                };
                lane += 1;
            }
            m += 1;
        }
        Self::with_qinv(zeta)
    }

    const fn with_qinv(zeta: [[i16; 16]; 8]) -> Self {
        let mut zeta_qinv = [[0i16; 16]; 8];
        let mut m = 0;
        while m < 8 {
            let mut lane = 0;
            while lane < 16 {
                zeta_qinv[m][lane] = zeta[m][lane].wrapping_mul(QINV);
                lane += 1;
            }
            m += 1;
        }
        Self { zeta, zeta_qinv }
    }

    /// The twiddle vectors of pair `m`.
    ///
    /// Out of line at opt-level `z`, which adds no copy: it only reads a
    /// public twiddle table, and its result is public.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn get(&self, m: usize) -> Twiddle {
        Twiddle {
            zeta: load_i16s(&self.zeta[m]),
            zeta_qinv: load_i16s(&self.zeta_qinv[m]),
        }
    }
}

static NTT_LEN8: Twiddles = Twiddles::layer(8, false);
static NTT_LEN4: Twiddles = Twiddles::layer(4, false);
static NTT_LEN2: Twiddles = Twiddles::layer(2, false);
static INVNTT_LEN2: Twiddles = Twiddles::layer(2, true);
static INVNTT_LEN4: Twiddles = Twiddles::layer(4, true);
static INVNTT_LEN8: Twiddles = Twiddles::layer(8, true);

/// The base-multiplication twiddles by vector, each with its `* q^-1`
/// companion: odd lane `2 * p + 1` of vector `i` belongs to coefficient pair
/// `8 * i + p`, which uses `ZETAS[64 + pair / 2]`, negated for odd pairs.
/// The even lanes are zero.
static BASEMUL: ([[i16; 16]; 16], [[i16; 16]; 16]) = {
    let (mut zeta, mut zeta_qinv) = ([[0i16; 16]; 16], [[0i16; 16]; 16]);
    let mut pair = 0;
    while pair < 128 {
        let z = ZETAS[64 + pair / 2];
        let z = if pair % 2 == 0 { z } else { -z };
        zeta[pair / 8][2 * (pair % 8) + 1] = z;
        zeta_qinv[pair / 8][2 * (pair % 8) + 1] = z.wrapping_mul(QINV);
        pair += 1;
    }
    (zeta, zeta_qinv)
};

/// A multiplier vector and its `* q^-1` companion.
#[derive(Clone, Copy)]
struct Twiddle {
    zeta: __m256i,
    zeta_qinv: __m256i,
}

/// `ZETAS[k]` in every lane.
///
/// Out of line at opt-level `z`, which adds no copy: it only reads the
/// public twiddle table, and its result is public.
#[inline]
#[target_feature(enable = "avx2")]
fn broadcast(k: usize) -> Twiddle {
    Twiddle {
        zeta: _mm256_set1_epi16(ZETAS[k]),
        zeta_qinv: _mm256_set1_epi16(ZETAS_QINV[k]),
    }
}

/// Lane-wise `fqmul($x, $w)` for `$x: __m256i`, `$w: Twiddle`: `hi(x * w) -
/// hi(lo(x * w * q^-1) * q)`.
macro_rules! fqmul {
    ($x:expr, $w:expr) => {{
        let (x, w): (__m256i, Twiddle) = ($x, $w);
        let t = _mm256_mullo_epi16(x, w.zeta_qinv);
        _mm256_sub_epi16(
            _mm256_mulhi_epi16(x, w.zeta),
            _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)),
        )
    }};
}

/// Lane-wise flooring `barrett_reduce`.
#[inline]
#[target_feature(enable = "avx2")]
fn barrett_reduce(a: __m256i) -> __m256i {
    let t = _mm256_srai_epi16::<10>(_mm256_mulhi_epi16(a, _mm256_set1_epi16(BARRETT_V)));
    _mm256_sub_epi16(a, _mm256_mullo_epi16(t, _mm256_set1_epi16(Q)))
}

/// The forward (Cooley-Tukey) butterfly `(a + t, a - t)` with `t =
/// fqmul(b, w)` on the places `$a`, `$b`.
macro_rules! ct {
    ($a:expr, $b:expr, $w:expr) => {{
        let t = fqmul!($b, $w);
        $b = _mm256_sub_epi16($a, t);
        $a = _mm256_add_epi16($a, t);
    }};
}

/// The inverse (Gentleman-Sande) butterfly `(barrett(a + b), fqmul(b - a,
/// w))` on the places `$a`, `$b`.
macro_rules! gs {
    ($a:expr, $b:expr, $w:expr) => {{
        let t = $a;
        $a = barrett_reduce(_mm256_add_epi16(t, $b));
        $b = fqmul!(_mm256_sub_epi16($b, t), $w);
    }};
}

/// Butterflies `$bf` (`ct` or `gs`) of span `$len` strided vectors over the
/// eight vectors `$v`, group `g` using `broadcast($k + g)` (`+`) or
/// `broadcast($k - g)` (`-`). Spelled out so every index is a constant;
/// see [`ntt_avx2_unchecked`].
macro_rules! strided_layer {
    ($bf:ident, $v:ident, 4, $k:literal $sign:tt) => {{
        let w = broadcast($k);
        $bf!($v[0], $v[4], w);
        $bf!($v[1], $v[5], w);
        $bf!($v[2], $v[6], w);
        $bf!($v[3], $v[7], w);
    }};
    ($bf:ident, $v:ident, 2, $k:literal $sign:tt) => {{
        let w = broadcast($k);
        $bf!($v[0], $v[2], w);
        $bf!($v[1], $v[3], w);
        let w = broadcast($k $sign 1);
        $bf!($v[4], $v[6], w);
        $bf!($v[5], $v[7], w);
    }};
    ($bf:ident, $v:ident, 1, $k:literal $sign:tt) => {{
        let w = broadcast($k);
        $bf!($v[0], $v[1], w);
        let w = broadcast($k $sign 1);
        $bf!($v[2], $v[3], w);
        let w = broadcast($k $sign 2);
        $bf!($v[4], $v[5], w);
        let w = broadcast($k $sign 3);
        $bf!($v[6], $v[7], w);
    }};
}

/// Swaps the high 128-bit half of `a` with the low half of `b`.
#[inline]
#[target_feature(enable = "avx2")]
fn transpose128(a: &mut __m256i, b: &mut __m256i) {
    let (x, y) = (*a, *b);
    *a = _mm256_permute2x128_si256::<0x20>(x, y);
    *b = _mm256_permute2x128_si256::<0x31>(x, y);
}

/// Swaps the odd 64-bit blocks of `a` with the even blocks of `b`.
#[inline]
#[target_feature(enable = "avx2")]
fn transpose64(a: &mut __m256i, b: &mut __m256i) {
    let (x, y) = (*a, *b);
    *a = _mm256_unpacklo_epi64(x, y);
    *b = _mm256_unpackhi_epi64(x, y);
}

/// Swaps the odd 32-bit blocks of `a` with the even blocks of `b`.
#[inline]
#[target_feature(enable = "avx2")]
fn transpose32(a: &mut __m256i, b: &mut __m256i) {
    let (x, y) = (*a, *b);
    *a = _mm256_blend_epi32::<0xAA>(x, _mm256_slli_epi64::<32>(y));
    *b = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(x), y);
}

/// The polynomial as eight pairs of 16-lane rows (coefficients `32 * m ..
/// 32 * m + 16` and `32 * m + 16 .. 32 * m + 32`).
#[inline(always)]
fn pairs(p: &Poly) -> &[[[i16; 16]; 2]] {
    p.as_chunks::<16>().0.as_chunks::<2>().0
}

#[inline(always)]
fn pairs_mut(p: &mut Poly) -> &mut [[[i16; 16]; 2]] {
    p.as_chunks_mut::<16>().0.as_chunks_mut::<2>().0
}

/// Loads vector `$j` of every pair of `$r: &Poly`: vectors `j, j + 2, ..,
/// j + 14`, which the layers of span 128, 64 and 32 combine only among
/// themselves.
macro_rules! load_strided {
    ($r:expr, $j:expr) => {{
        let (pairs, j): (&[[[i16; 16]; 2]], usize) = (pairs($r), $j);
        [
            load_i16s(&pairs[0][j]),
            load_i16s(&pairs[1][j]),
            load_i16s(&pairs[2][j]),
            load_i16s(&pairs[3][j]),
            load_i16s(&pairs[4][j]),
            load_i16s(&pairs[5][j]),
            load_i16s(&pairs[6][j]),
            load_i16s(&pairs[7][j]),
        ]
    }};
}

/// Stores the eight vectors `$v` as vector `$j` of every pair of `$r: &mut
/// Poly`, the reverse of `load_strided!`.
macro_rules! store_strided {
    ($r:expr, $j:expr, $v:expr) => {{
        let [v0, v1, v2, v3, v4, v5, v6, v7]: [__m256i; 8] = $v;
        let (pairs, j): (&mut [[[i16; 16]; 2]], usize) = (pairs_mut($r), $j);
        store_i16s(&mut pairs[0][j], v0);
        store_i16s(&mut pairs[1][j], v1);
        store_i16s(&mut pairs[2][j], v2);
        store_i16s(&mut pairs[3][j], v3);
        store_i16s(&mut pairs[4][j], v4);
        store_i16s(&mut pairs[5][j], v5);
        store_i16s(&mut pairs[6][j], v6);
        store_i16s(&mut pairs[7][j], v7);
    }};
}

/// `mlkem_soft::ntt`.
///
/// The strided pass is spelled out, and the butterflies, Montgomery
/// products and strided loads and stores are macros: at opt-level `z` LLVM
/// kept the `#[inline]` helpers out of line and handed them the
/// coefficient vectors (copies of secret coefficients) through the stack,
/// and at `z`, `s` and `2` the rolled layer loops kept the strided vectors
/// in stack memory nothing wipes. The twiddle helpers, still out of line at
/// `z`, only produce public vectors; the coefficient vectors live across
/// those calls in spill slots.
#[target_feature(enable = "avx2")]
fn ntt_avx2_unchecked(r: &mut Poly) {
    // Spans 128, 64 and 32 on each strided half, in registers: span `len`
    // strided vectors has `4 / len` groups, the first using `ZETAS[4 / len]`.
    for j in 0..2 {
        let mut v = load_strided!(r, j);
        strided_layer!(ct, v, 4, 1 +);
        strided_layer!(ct, v, 2, 2 +);
        strided_layer!(ct, v, 1, 4 +);
        store_strided!(r, j, v);
    }
    // Spans 16, 8, 4 and 2 and the final reduction on each pair.
    for (m, [a_row, b_row]) in pairs_mut(r).iter_mut().enumerate() {
        let (mut a, mut b) = (load_i16s(a_row), load_i16s(b_row));
        let (a, b) = (&mut a, &mut b);
        ct!(*a, *b, broadcast(8 + m));
        transpose128(a, b);
        ct!(*a, *b, NTT_LEN8.get(m));
        transpose64(a, b);
        ct!(*a, *b, NTT_LEN4.get(m));
        transpose32(a, b);
        ct!(*a, *b, NTT_LEN2.get(m));
        *a = barrett_reduce(*a);
        *b = barrett_reduce(*b);
        transpose32(a, b);
        transpose64(a, b);
        transpose128(a, b);
        store_i16s(a_row, *a);
        store_i16s(b_row, *b);
    }
}

/// [`ntt_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn ntt_avx2(_: Avx2, r: &mut Poly) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { ntt_avx2_unchecked(r) }
}

/// `mlkem_soft::invntt_tomont`, spelled out like [`ntt_avx2_unchecked`].
#[target_feature(enable = "avx2")]
fn invntt_tomont_avx2_unchecked(r: &mut Poly) {
    // Spans 2, 4, 8 and 16 on each pair.
    for (m, [a_row, b_row]) in pairs_mut(r).iter_mut().enumerate() {
        let (mut a, mut b) = (load_i16s(a_row), load_i16s(b_row));
        let (a, b) = (&mut a, &mut b);
        transpose128(a, b);
        transpose64(a, b);
        transpose32(a, b);
        gs!(*a, *b, INVNTT_LEN2.get(m));
        transpose32(a, b);
        gs!(*a, *b, INVNTT_LEN4.get(m));
        transpose64(a, b);
        gs!(*a, *b, INVNTT_LEN8.get(m));
        transpose128(a, b);
        gs!(*a, *b, broadcast(15 - m));
        store_i16s(a_row, *a);
        store_i16s(b_row, *b);
    }
    // Spans 32, 64 and 128 and the final scaling on each strided half:
    // span `len` strided vectors has `4 / len` groups, the first using
    // `ZETAS[8 / len - 1]` and the rest counting down.
    let f = Twiddle {
        zeta: _mm256_set1_epi16(INVNTT_F),
        zeta_qinv: _mm256_set1_epi16(INVNTT_F.wrapping_mul(QINV)),
    };
    for j in 0..2 {
        let mut v = load_strided!(r, j);
        strided_layer!(gs, v, 1, 7 -);
        strided_layer!(gs, v, 2, 3 -);
        strided_layer!(gs, v, 4, 1 -);
        let [v0, v1, v2, v3, v4, v5, v6, v7] = v;
        store_strided!(
            r,
            j,
            [
                fqmul!(v0, f),
                fqmul!(v1, f),
                fqmul!(v2, f),
                fqmul!(v3, f),
                fqmul!(v4, f),
                fqmul!(v5, f),
                fqmul!(v6, f),
                fqmul!(v7, f),
            ]
        );
    }
}

/// [`invntt_tomont_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn invntt_tomont_avx2(_: Avx2, r: &mut Poly) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { invntt_tomont_avx2_unchecked(r) }
}

/// `mlkem_soft::basemul_acc` for `R` rows `a[i]` against the same `b`, sixteen
/// coefficients (eight residues `x0 + x1 X`) at a time in natural order.
///
/// `vpmaddwd` with `(b0, zeta b1)` and with `(b1, b0)` gives each residue
/// product's two coefficients as 32-bit sums, which are added up over `K`
/// and Montgomery-reduced once. The sums are below `2 K * 2^12 * 2^12 <
/// 2^27`, so the result matches the portable code's, which reduces every
/// product, modulo `q`; both are Barrett-reduced, where 0 may be either 0
/// or `q`.
#[target_feature(enable = "avx2")]
fn basemul_rows_avx2_unchecked<const K: usize, const R: usize>(
    r: [&mut Poly; R],
    a: [&[Poly; K]; R],
    b: &[Poly; K],
) {
    let (q, qinv) = (_mm256_set1_epi16(Q), _mm256_set1_epi16(QINV));
    // Swaps the 16-bit halves of every 32-bit lane.
    let swap = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    let mut r = r.map(|r| r.as_chunks_mut::<16>().0);
    for i in 0..N / 16 {
        let w = Twiddle {
            zeta: load_i16s(&BASEMUL.0[i]),
            zeta_qinv: load_i16s(&BASEMUL.1[i]),
        };
        let mut constant = [_mm256_setzero_si256(); K];
        let mut linear = [_mm256_setzero_si256(); K];
        for k in 0..K {
            let b = load_i16s(&b[k].as_chunks::<16>().0[i]);
            constant[k] = _mm256_blend_epi16::<0xAA>(b, fqmul!(b, w));
            linear[k] = _mm256_shuffle_epi8(b, swap);
        }
        for (r, a) in r.iter_mut().zip(a) {
            let (mut c0, mut c1) = (_mm256_setzero_si256(), _mm256_setzero_si256());
            for k in 0..K {
                let a = load_i16s(&a[k].as_chunks::<16>().0[i]);
                c0 = _mm256_add_epi32(c0, _mm256_madd_epi16(a, constant[k]));
                c1 = _mm256_add_epi32(c1, _mm256_madd_epi16(a, linear[k]));
            }
            // The low and high halves of the sums, in natural order.
            let low = _mm256_blend_epi16::<0xAA>(c0, _mm256_slli_epi32::<16>(c1));
            let high = _mm256_blend_epi16::<0xAA>(_mm256_srli_epi32::<16>(c0), c1);
            let t = _mm256_mulhi_epi16(_mm256_mullo_epi16(low, qinv), q);
            store_i16s(&mut r[i], barrett_reduce(_mm256_sub_epi16(high, t)));
        }
    }
}

/// [`basemul_rows_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn basemul_rows_avx2<const K: usize, const R: usize>(
    _: Avx2,
    r: [&mut Poly; R],
    a: [&[Poly; K]; R],
    b: &[Poly; K],
) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { basemul_rows_avx2_unchecked(r, a, b) }
}

/// `super::poly_add_assign` of each of `addends`, then `super::poly_reduce`.
#[target_feature(enable = "avx2")]
fn add_reduce_avx2_unchecked<const M: usize>(r: &mut Poly, addends: [&Poly; M]) {
    for (i, r) in r.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let mut x = load_i16s(r);
        for a in addends {
            x = _mm256_add_epi16(x, load_i16s(&a.as_chunks::<16>().0[i]));
        }
        store_i16s(r, barrett_reduce(x));
    }
}

/// [`add_reduce_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn add_reduce_avx2<const M: usize>(_: Avx2, r: &mut Poly, addends: [&Poly; M]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { add_reduce_avx2_unchecked(r, addends) }
}

/// `super::poly_tomont`, `super::poly_add_assign` of `a`, then
/// `super::poly_reduce`.
#[target_feature(enable = "avx2")]
fn tomont_add_reduce_avx2_unchecked(r: &mut Poly, a: &Poly) {
    let w = Twiddle {
        zeta: _mm256_set1_epi16(R2),
        zeta_qinv: _mm256_set1_epi16(R2.wrapping_mul(QINV)),
    };
    let rows = r.as_chunks_mut::<16>().0.iter_mut();
    for (r, a) in rows.zip(a.as_chunks::<16>().0) {
        let x = fqmul!(load_i16s(r), w);
        store_i16s(r, barrett_reduce(_mm256_add_epi16(x, load_i16s(a))));
    }
}

/// [`tomont_add_reduce_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn tomont_add_reduce_avx2(_: Avx2, r: &mut Poly, a: &Poly) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { tomont_add_reduce_avx2_unchecked(r, a) }
}

/// The first and the last sixteen of the bytes `$bytes: &[u8; L]` as the low
/// and high half of a vector, so that a group of 20 or 24 bytes is read
/// without touching its neighbors.
macro_rules! load_halves {
    ($bytes:expr) => {{
        let low = load128($bytes.first_chunk().expect("sixteen bytes"));
        let high = load128($bytes.last_chunk().expect("sixteen bytes"));
        _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(low), high)
    }};
}

/// Maps Barrett-reduced coefficients in `[0, q]` to `[0, q)`: as unsigned
/// numbers, `x - q` is the smaller one only for `x = q`.
macro_rules! canonical {
    ($x:expr) => {{
        let x: __m256i = $x;
        _mm256_min_epu16(x, _mm256_sub_epi16(x, _mm256_set1_epi16(Q)))
    }};
}

/// The sixteen 12-bit fields of 24 bytes. A macro because `super::decode12`
/// also decodes secret keys (see [`ntt_avx2_unchecked`]).
macro_rules! unpack12 {
    ($bytes:expr) => {{
        let bytes: &[u8; 24] = $bytes;
        // The bytes `3 * j / 2` and `3 * j / 2 + 1` of field `j`; the high
        // half starts at byte 8, so its first field is at 4.
        let gather = _mm256_setr_epi8(
            0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11, 4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11,
            12, 13, 14, 14, 15,
        );
        let x = _mm256_shuffle_epi8(load_halves!(bytes), gather);
        _mm256_blend_epi16::<0xAA>(
            _mm256_and_si256(x, _mm256_set1_epi16(0x0fff)),
            _mm256_srli_epi16::<4>(x),
        )
    }};
}

/// `super::cbd2_poly`: every byte's bits are summed in pairs, the pairs
/// subtracted (offset by 3 to stay in their nibble), and the two nibbles
/// widened to the byte's two coefficients.
#[target_feature(enable = "avx2")]
fn cbd2_avx2_unchecked(r: &mut Poly, bytes: &[u8; 128]) {
    let (ones, twos) = (_mm256_set1_epi8(0x55), _mm256_set1_epi8(0x33));
    let (nibble, three) = (_mm256_set1_epi8(0x0f), _mm256_set1_epi8(3));
    let rows = r.as_chunks_mut::<16>().0.as_chunks_mut::<4>().0.iter_mut();
    for ([r0, r1, r2, r3], bytes) in rows.zip(bytes.as_chunks::<32>().0) {
        let x = load(bytes);
        let x = _mm256_add_epi8(
            _mm256_and_si256(x, ones),
            _mm256_and_si256(_mm256_srli_epi16::<1>(x), ones),
        );
        let x = _mm256_sub_epi8(
            _mm256_add_epi8(_mm256_and_si256(x, twos), twos),
            _mm256_and_si256(_mm256_srli_epi16::<2>(x), twos),
        );
        let even = _mm256_sub_epi8(_mm256_and_si256(x, nibble), three);
        let odd = _mm256_sub_epi8(_mm256_and_si256(_mm256_srli_epi16::<4>(x), nibble), three);
        let (a, b) = (
            _mm256_unpacklo_epi8(even, odd),
            _mm256_unpackhi_epi8(even, odd),
        );
        store_i16s(r0, _mm256_cvtepi8_epi16(_mm256_castsi256_si128(a)));
        store_i16s(r1, _mm256_cvtepi8_epi16(_mm256_castsi256_si128(b)));
        store_i16s(r2, _mm256_cvtepi8_epi16(_mm256_extracti128_si256::<1>(a)));
        store_i16s(r3, _mm256_cvtepi8_epi16(_mm256_extracti128_si256::<1>(b)));
    }
}

/// [`cbd2_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn cbd2_avx2(_: Avx2, r: &mut Poly, bytes: &[u8; 128]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { cbd2_avx2_unchecked(r, bytes) }
}

/// `super::encode12`, 24 bytes from sixteen coefficients at a time.
#[target_feature(enable = "avx2")]
fn encode12_avx2_unchecked(bytes: &mut [u8; POLYBYTES], a: &Poly) {
    // `x0 + 2^12 x1` for each pair, then its three bytes.
    let join = _mm256_set1_epi32(1 | (1 << (16 + 12)));
    let pack = _mm256_setr_epi8(
        0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1, 0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13,
        14, -1, -1, -1, -1,
    );
    let close = _mm256_setr_epi32(0, 1, 2, 4, 5, 6, 3, 7);
    let groups = bytes.as_chunks_mut::<24>().0.iter_mut();
    for (group, a) in groups.zip(a.as_chunks::<16>().0) {
        let x = _mm256_madd_epi16(canonical!(load_i16s(a)), join);
        let x = _mm256_permutevar8x32_epi32(_mm256_shuffle_epi8(x, pack), close);
        let (low, high) = group.split_first_chunk_mut().expect("24 bytes");
        store128(low, _mm256_castsi256_si128(x));
        let high = high.first_chunk_mut().expect("eight bytes");
        *high = _mm256_extract_epi64::<2>(x).to_le_bytes();
    }
}

/// [`encode12_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn encode12_avx2(_: Avx2, bytes: &mut [u8; POLYBYTES], a: &Poly) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { encode12_avx2_unchecked(bytes, a) }
}

/// `super::decode12`, sixteen coefficients from 24 bytes at a time.
#[target_feature(enable = "avx2")]
fn decode12_avx2_unchecked(r: &mut Poly, bytes: &[u8; POLYBYTES]) -> bool {
    let max = _mm256_set1_epi16(Q - 1);
    let mut above = _mm256_setzero_si256();
    let rows = r.as_chunks_mut::<16>().0.iter_mut();
    for (r, group) in rows.zip(bytes.as_chunks::<24>().0) {
        let x = unpack12!(group);
        above = _mm256_or_si256(above, _mm256_cmpgt_epi16(x, max));
        store_i16s(r, x);
    }
    _mm256_testz_si256(above, above) == 1
}

/// [`decode12_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn decode12_avx2(_: Avx2, r: &mut Poly, bytes: &[u8; POLYBYTES]) -> bool {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { decode12_avx2_unchecked(r, bytes) }
}

/// `super::compress_u`, twenty bytes from sixteen coefficients at a time.
///
/// `Compress_10(x)` is `(2^13 x / q + 4) >> 3`. `h = (8 V x) >> 16` for the
/// Barrett multiplier `V`, slightly above `2^26 / q`, is `floor(2^13 x / q)`
/// or, where `8 V x mod 2^16` is no more than the excess (below `x + 15`),
/// one more. The correction subtracts that one; `super::tests` checks every
/// coefficient.
#[target_feature(enable = "avx2")]
fn compress10_avx2_unchecked(bytes: &mut [[u8; 20]], rows: &[[i16; 16]]) {
    let (v, v8) = (
        _mm256_set1_epi16(BARRETT_V),
        _mm256_set1_epi16(BARRETT_V.wrapping_mul(8)),
    );
    let (slack, round) = (_mm256_set1_epi16(15), _mm256_set1_epi16(1 << 12));
    let mask = _mm256_set1_epi16(0x3ff);
    // `t0 + 2^10 t1` in every 32-bit lane, then the two of a 64-bit lane
    // next to each other in its low forty bits.
    let join = _mm256_set1_epi32(1 | (1 << (16 + 10)));
    let align = _mm256_setr_epi32(12, 0, 12, 0, 12, 0, 12, 0);
    // The low half's ten bytes at the front, and the high half's from byte
    // 10 on, wrapping around.
    let pack = _mm256_setr_epi8(
        0, 1, 2, 3, 4, 8, 9, 10, 11, 12, -1, -1, -1, -1, -1, -1, 9, 10, 11, 12, -1, -1, -1, -1, -1,
        -1, 0, 1, 2, 3, 4, 8,
    );
    for (bytes, row) in bytes.iter_mut().zip(rows) {
        let x = load_i16s(row);
        let low = _mm256_mullo_epi16(x, v8);
        let high = _mm256_mulhi_epi16(_mm256_slli_epi16::<3>(x), v);
        let excess = _mm256_sub_epi16(low, _mm256_add_epi16(x, slack));
        let excess = _mm256_srli_epi16::<15>(_mm256_andnot_si256(low, excess));
        let t = _mm256_mulhrs_epi16(_mm256_sub_epi16(high, excess), round);
        let t = _mm256_madd_epi16(_mm256_and_si256(t, mask), join);
        let t = _mm256_srli_epi64::<12>(_mm256_sllv_epi32(t, align));
        let t = _mm256_shuffle_epi8(t, pack);
        let (first, second) = (_mm256_castsi256_si128(t), _mm256_extracti128_si256::<1>(t));
        let (head, tail) = bytes.split_first_chunk_mut().expect("twenty bytes");
        store128(head, _mm_blend_epi16::<0xE0>(first, second));
        tail.copy_from_slice(&_mm_cvtsi128_si32(second).to_le_bytes());
    }
}

/// [`compress10_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn compress10_avx2(_: Avx2, bytes: &mut [[u8; 20]], rows: &[[i16; 16]]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { compress10_avx2_unchecked(bytes, rows) }
}

/// `super::decompress_u`, sixteen coefficients from twenty bytes at a time:
/// `vpmulhrsw` of `32 t` and `q` is `(t q + 512) >> 10`. The input is the
/// public ciphertext.
#[target_feature(enable = "avx2")]
fn decompress10_avx2_unchecked(rows: &mut [[i16; 16]], bytes: &[[u8; 20]]) {
    // The two bytes holding field `j`; the high half starts at byte 4, so
    // its first field is at 6.
    let gather = _mm256_setr_epi8(
        0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9, 6, 7, 7, 8, 8, 9, 9, 10, 11, 12, 12, 13,
        13, 14, 14, 15,
    );
    // Moves the field, at bit 0, 2, 4 or 6, to the top ten bits.
    let align = _mm256_set1_epi64x(0x0001_0004_0010_0040);
    let mask = _mm256_set1_epi16(0x3ff << 5);
    let q = _mm256_set1_epi16(Q);
    for (row, bytes) in rows.iter_mut().zip(bytes) {
        let x = _mm256_mullo_epi16(_mm256_shuffle_epi8(load_halves!(bytes), gather), align);
        let x = _mm256_and_si256(_mm256_srli_epi16::<1>(x), mask);
        store_i16s(row, _mm256_mulhrs_epi16(x, q));
    }
}

/// [`decompress10_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn decompress10_avx2(_: Avx2, rows: &mut [[i16; 16]], bytes: &[[u8; 20]]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { decompress10_avx2_unchecked(rows, bytes) }
}

/// `super::compress_v`: `Compress_4(x)` is `(2^10 x / q + 32) >> 6`, for which
/// the Barrett multiplier is precise enough (`super::tests` checks every
/// coefficient).
#[target_feature(enable = "avx2")]
fn compress4_avx2_unchecked(bytes: &mut [u8; 128], a: &Poly) {
    let (v, round) = (_mm256_set1_epi16(BARRETT_V), _mm256_set1_epi16(1 << 9));
    let mask = _mm256_set1_epi16(0x0f);
    // `t0 + 16 t1` for each pair of bytes.
    let join = _mm256_set1_epi16(0x1001);
    let order = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
    macro_rules! nibbles {
        ($row:expr) => {{
            let t = _mm256_mulhrs_epi16(_mm256_mulhi_epi16(load_i16s($row), v), round);
            _mm256_and_si256(t, mask)
        }};
    }
    let groups = bytes.as_chunks_mut::<32>().0.iter_mut();
    for (bytes, [a, b, c, d]) in groups.zip(a.as_chunks::<16>().0.as_chunks::<4>().0) {
        let low = _mm256_packus_epi16(nibbles!(a), nibbles!(b));
        let high = _mm256_packus_epi16(nibbles!(c), nibbles!(d));
        let t = _mm256_packus_epi16(
            _mm256_maddubs_epi16(low, join),
            _mm256_maddubs_epi16(high, join),
        );
        store(bytes, _mm256_permutevar8x32_epi32(t, order));
    }
}

/// [`compress4_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn compress4_avx2(_: Avx2, bytes: &mut [u8; 128], a: &Poly) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { compress4_avx2_unchecked(bytes, a) }
}

/// `super::decompress_v`: `vpmulhrsw` of `2^11 t` and `q` is `(t q + 8) >>
/// 4`. The input is the public ciphertext.
#[target_feature(enable = "avx2")]
fn decompress4_avx2_unchecked(r: &mut Poly, bytes: &[u8; 128]) {
    let spread = _mm256_setr_epi8(
        0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7,
        7, 7,
    );
    // The nibble of the even and odd lanes, and its factor to bit 11.
    let nibble = _mm256_set1_epi32(0x00f0_000f);
    let align = _mm256_set1_epi32((1 << (16 + 7)) | (1 << 11));
    let q = _mm256_set1_epi16(Q);
    let rows = r.as_chunks_mut::<16>().0.iter_mut();
    for (r, bytes) in rows.zip(bytes.as_chunks::<8>().0) {
        let x = _mm256_set1_epi64x(i64::from_le_bytes(*bytes));
        let x = _mm256_and_si256(_mm256_shuffle_epi8(x, spread), nibble);
        store_i16s(r, _mm256_mulhrs_epi16(_mm256_mullo_epi16(x, align), q));
    }
}

/// [`decompress4_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn decompress4_avx2(_: Avx2, r: &mut Poly, bytes: &[u8; 128]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { decompress4_avx2_unchecked(r, bytes) }
}

/// Bit `j` in lane `j`.
static BITS: [i16; 16] = {
    let mut bits = [0; 16];
    let mut j = 0;
    while j < 16 {
        bits[j] = (1u16 << j) as i16;
        j += 1;
    }
    bits
};

/// `super::poly_from_msg`: sixteen message bits in every lane, tested against
/// the lane's bit.
#[target_feature(enable = "avx2")]
fn poly_from_msg_avx2_unchecked(r: &mut Poly, m: &[u8; 32]) {
    let bits = load_i16s(&BITS);
    let half = _mm256_set1_epi16((Q + 1) / 2);
    let rows = r.as_chunks_mut::<16>().0.iter_mut();
    for (r, bytes) in rows.zip(m.as_chunks::<2>().0) {
        let x = _mm256_and_si256(_mm256_set1_epi16(i16::from_le_bytes(*bytes)), bits);
        store_i16s(r, _mm256_and_si256(_mm256_cmpeq_epi16(x, bits), half));
    }
}

/// [`poly_from_msg_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn poly_from_msg_avx2(_: Avx2, r: &mut Poly, m: &[u8; 32]) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { poly_from_msg_avx2_unchecked(r, m) }
}

/// `super::poly_to_msg` of a Barrett-reduced polynomial: `Compress_1` is 1
/// exactly for the coefficients in `[833, 2496]` (`q` itself maps to 0), one
/// comparison after moving 833 to the most negative number.
#[target_feature(enable = "avx2")]
fn poly_to_msg_avx2_unchecked(m: &mut [u8; 32], a: &Poly) {
    let offset = _mm256_set1_epi16(i16::MIN.wrapping_sub(833));
    let end = _mm256_set1_epi16(i16::MIN + 1664);
    macro_rules! ones {
        ($row:expr) => {
            _mm256_cmpgt_epi16(end, _mm256_add_epi16(load_i16s($row), offset))
        };
    }
    let groups = m.as_chunks_mut::<4>().0.iter_mut();
    for (bytes, [a, b]) in groups.zip(a.as_chunks::<16>().0.as_chunks::<2>().0) {
        let t = _mm256_permute4x64_epi64::<0b11_01_10_00>(_mm256_packs_epi16(ones!(a), ones!(b)));
        *bytes = _mm256_movemask_epi8(t).to_le_bytes();
    }
}

/// [`poly_to_msg_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn poly_to_msg_avx2(_: Avx2, m: &mut [u8; 32], a: &Poly) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { poly_to_msg_avx2_unchecked(m, a) }
}

/// `super::rej_uniform` sixteen candidates (24 bytes) at a time, while `poly`
/// has room for all of them: each eight are packed to the front by a
/// [`REJ_COMPRESS`] shuffle and stored at `poly[*filled..]`, and `*filled`
/// advances by the number accepted, so the next ones overwrite the zeros
/// behind them. Returns the bytes consumed. The table index and the loop
/// depend on the candidates, which is fine: the matrix is public.
#[target_feature(enable = "avx2")]
fn rej_uniform_avx2_unchecked(poly: &mut Poly, filled: &mut usize, bytes: &[u8]) -> usize {
    let q = _mm256_set1_epi16(Q);
    let (mut n, mut used) = (*filled, 0);
    for group in bytes.as_chunks::<24>().0 {
        if n > N - 16 {
            break;
        }
        let x = unpack12!(group);
        let accepted = _mm256_cmpgt_epi16(q, x);
        // One bit per candidate, the high half's in bits 16 to 23.
        let mask = _mm256_movemask_epi8(_mm256_packs_epi16(accepted, _mm256_setzero_si256()));
        for (x, mask) in [
            (_mm256_castsi256_si128(x), mask as u8),
            (_mm256_extracti128_si256::<1>(x), (mask >> 16) as u8),
        ] {
            let packed = _mm_shuffle_epi8(x, load128(&REJ_COMPRESS[usize::from(mask)]));
            let slots = poly[n..].first_chunk_mut().expect("eight free slots");
            store128_i16s(slots, packed);
            n += usize::from(REJ_COUNT[usize::from(mask)]);
        }
        used += group.len();
    }
    *filled = n;
    used
}

/// [`rej_uniform_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn rej_uniform_avx2(_: Avx2, poly: &mut Poly, filled: &mut usize, bytes: &[u8]) -> usize {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { rej_uniform_avx2_unchecked(poly, filled, bytes) }
}

/// `super::rej_uniform`, 32 candidates (48 bytes) at a time with
/// `vpcompressw`, whose timing may depend on the candidates: the matrix is
/// public. Masked loads and stores handle the end of `bytes` and of `poly`,
/// so it consumes everything it is given.
#[target_feature(enable = "avx2,avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
fn rej_uniform_avx512_unchecked(poly: &mut Poly, filled: &mut usize, bytes: &[u8]) -> usize {
    // The bytes `3 * j / 2` and `3 * j / 2 + 1` of candidate `j`.
    const GATHER: [u8; 64] = {
        let mut gather = [0; 64];
        let mut j = 0;
        while j < 32 {
            gather[2 * j] = (3 * j / 2) as u8;
            gather[2 * j + 1] = (3 * j / 2 + 1) as u8;
            j += 1;
        }
        gather
    };
    let gather = load512(&GATHER);
    let (field, q) = (_mm512_set1_epi16(0x0fff), _mm512_set1_epi16(Q));
    let mut n = *filled;
    for group in bytes.chunks(48) {
        let x = _mm512_permutexvar_epi8(gather, load_part512(group));
        let x = _mm512_mask_srli_epi16::<4>(x, 0xAAAA_AAAA, x);
        let x = _mm512_and_si512(x, field);
        let present = ((1u64 << (group.len() / 3 * 2)) - 1) as u32;
        let accepted = _mm512_mask_cmplt_epu16_mask(present, x, q);
        let slots = &mut poly[n..];
        let count = slots.len().min(accepted.count_ones() as usize);
        store_part_i16s512(
            &mut slots[..count],
            _mm512_maskz_compress_epi16(accepted, x),
        );
        n += count;
    }
    *filled = n;
    bytes.len()
}

/// [`rej_uniform_avx512_unchecked`], safe to call with an [`Avx512Vbmi2`]
/// token.
#[inline(always)]
fn rej_uniform_avx512(_: Avx512Vbmi2, poly: &mut Poly, filled: &mut usize, bytes: &[u8]) -> usize {
    // SAFETY: an `Avx512Vbmi2` token exists only after detection of the
    // features the kernel is compiled for.
    unsafe { rej_uniform_avx512_unchecked(poly, filled, bytes) }
}
