//! Four-lane Montgomery butterflies and pointwise products on AArch64.
//!
//! Polynomial storage belongs to the caller and is wiped on drop. Vector
//! intermediates stay in registers and spill slots.

use core::arch::aarch64::*;

use super::arith::{INVERSE_SCALE, N, Poly, Q, QINV, ZETAS, accept_candidates, matrix_candidates};
use crate::aarch64::Neon;

#[inline]
#[target_feature(enable = "neon")]
fn load(words: &[i32; 4]) -> int32x4_t {
    // SAFETY: words contains four initialized i32s, and vld1q_s32 needs only
    // i32 alignment.
    unsafe { vld1q_s32(words.as_ptr()) }
}

#[inline]
#[target_feature(enable = "neon")]
fn store(words: &mut [i32; 4], value: int32x4_t) {
    // SAFETY: words contains four writable i32s, and vst1q_s32 needs only i32
    // alignment.
    unsafe { vst1q_s32(words.as_mut_ptr(), value) }
}

/// Maps `(-q, q)` to `[0, q)`: of a number and the number plus `q`, the
/// smaller as unsigned numbers.
#[inline]
#[target_feature(enable = "neon")]
fn nonnegative(x: int32x4_t) -> int32x4_t {
    let sum = vaddq_s32(x, vdupq_n_s32(Q));
    vreinterpretq_s32_u32(vminq_u32(
        vreinterpretq_u32_s32(x),
        vreinterpretq_u32_s32(sum),
    ))
}

#[inline]
#[target_feature(enable = "neon")]
fn canonicalize_forward(x: int32x4_t) -> int32x4_t {
    // Replacing q by 2^23 changes the quotient by < 9*(2^23-q)/2^23
    // for |x| < 9*q. Nearest-integer rounding adds at most 1/2, so the
    // resulting residue is in (-q,q) and a single sign correction suffices.
    let quotient = vrshrq_n_s32::<23>(x);
    nonnegative(vmlsq_n_s32(x, quotient, Q))
}

/// The Montgomery product of canonical coefficients. It is only as large as
/// `q^2 / 2^32 + q / 2 < 0.502 q` in magnitude.
#[inline]
#[target_feature(enable = "neon")]
fn mul(x: int32x4_t, y: int32x4_t) -> int32x4_t {
    let low = vmulq_s32(vmulq_s32(x, y), vdupq_n_s32(QINV));
    let q = vdupq_n_s32(Q);
    // x*y and low*q have identical low 32 bits. Their signed high halves
    // at bit 31 therefore differ by exactly twice the Montgomery result.
    // Neither doubling multiply saturates: y and q are in [0, q].
    let xy = vqdmulhq_s32(x, y);
    let correction = vqdmulhq_s32(low, q);
    vhsubq_s32(xy, correction)
}

// For a known Montgomery root, convert once to its ordinary representative
// and the nearest integer to 2^31 * root/q. SQRDMULH then estimates the
// quotient of x*root/q with error at most 1/2 + |x|/2^32 < 1. Thus the
// multiply-subtract modulo 2^32 leaves the exact residue in (-q, q).
const fn twiddle(mont: i32) -> [i32; 2] {
    let q = Q as i64;
    let r_inv = q + ((1 - q * QINV as i64) >> 32);
    scaled(mont as i64 * r_inv % q)
}

const fn scaled(root: i64) -> [i32; 2] {
    let q = Q as i64;
    [root as i32, (((root << 31) + q / 2) / q) as i32]
}

/// The roots of two fused layers for a group of the outer one, `ZETAS[p]`:
/// its own [`twiddle`], and those of its halves, `ZETAS[2 * p]` and
/// `ZETAS[2 * p + 1]`.
const PAIRS: [[[i32; 4]; 2]; 32] = {
    let mut out = [[[0; 4]; 2]; 32];
    let mut p = 0;
    while p < out.len() {
        let [root, scaled] = twiddle(ZETAS[p]);
        let ([a, b], [c, d]) = (twiddle(ZETAS[2 * p]), twiddle(ZETAS[2 * p + 1]));
        out[p] = [[root, scaled, 0, 0], [a, b, c, d]];
        p += 1;
    }
    out
};

// Length-1 butterflies take four different roots per vector; length-2
// butterflies repeat each root in two adjacent lanes.
const fn short_roots(len: usize, inverse: bool) -> [[[i32; 4]; 2]; N / 8] {
    let mut out = [[[0; 4]; 2]; N / 8];
    let mut g = 0;
    while g < out.len() {
        let mut j = 0;
        while j < 4 {
            let offset = (4 * g + j) / len;
            let index = if inverse {
                N / len - 1 - offset
            } else {
                N / (2 * len) + offset
            };
            let [root, scaled] = twiddle(ZETAS[index]);
            out[g][0][j] = if inverse { -root } else { root };
            out[g][1][j] = if inverse { -scaled } else { scaled };
            j += 1;
        }
        g += 1;
    }
    out
}

const FWD1: [[[i32; 4]; 2]; N / 8] = short_roots(1, false);
const FWD2: [[[i32; 4]; 2]; N / 8] = short_roots(2, false);
const INV1: [[[i32; 4]; 2]; N / 8] = short_roots(1, true);
const INV2: [[[i32; 4]; 2]; N / 8] = short_roots(2, true);

#[inline]
#[target_feature(enable = "neon")]
fn mul_roots(x: int32x4_t, roots: &[[i32; 4]; 2]) -> int32x4_t {
    let quot = vqrdmulhq_s32(x, load(&roots[1]));
    vmlsq_n_s32(vmulq_s32(x, load(&roots[0])), quot, Q)
}

/// The product of `x` and the [`twiddle`] in lanes `R` and `S` of `roots`.
#[inline]
#[target_feature(enable = "neon")]
fn mul_root<const R: i32, const S: i32>(x: int32x4_t, roots: int32x4_t) -> int32x4_t {
    let quot = vqrdmulhq_laneq_s32::<S>(x, roots);
    vmlsq_n_s32(vmulq_laneq_s32::<R>(x, roots), quot, Q)
}

/// Applies `f` to the corresponding vectors of the four quarters of `group`,
/// `LEN` coefficients each.
#[inline]
#[target_feature(enable = "neon")]
fn map_quarters<const LEN: usize>(group: &mut [i32], f: impl Fn([int32x4_t; 4]) -> [int32x4_t; 4]) {
    let (ab, cd) = group.split_at_mut(2 * LEN);
    let (a, b) = ab.split_at_mut(LEN);
    let (c, d) = cd.split_at_mut(LEN);
    let [a, b, c, d] = [a, b, c, d].map(|x| x.as_chunks_mut::<4>().0);
    for (((a, b), c), d) in a.iter_mut().zip(b).zip(c).zip(d) {
        let [w, x, y, z] = f([load(a), load(b), load(c), load(d)]);
        store(a, w);
        store(b, x);
        store(c, y);
        store(d, z);
    }
}

/// The forward layers of the spans `2 * LEN` and `LEN`.
#[inline]
#[target_feature(enable = "neon")]
fn forward_layers<const LEN: usize>(poly: &mut Poly) {
    let groups = const { N / (4 * LEN) };
    let roots = &PAIRS[groups..2 * groups];
    for (group, [parent, halves]) in poly.0.chunks_exact_mut(4 * LEN).zip(roots) {
        let (parent, halves) = (load(parent), load(halves));
        map_quarters::<LEN>(group, |[a, b, c, d]| {
            let c = mul_root::<0, 1>(c, parent);
            let d = mul_root::<0, 1>(d, parent);
            let (x, z) = (vaddq_s32(a, c), vsubq_s32(a, c));
            let y = mul_root::<0, 1>(vaddq_s32(b, d), halves);
            let w = mul_root::<2, 3>(vsubq_s32(b, d), halves);
            [
                vaddq_s32(x, y),
                vsubq_s32(x, y),
                vaddq_s32(z, w),
                vsubq_s32(z, w),
            ]
        });
    }
}

/// Two layers of inverse butterflies on one vector of each quarter of a
/// group, with the row of [`PAIRS`] of its outer layer. The roots of the
/// inverse transform are the negated forward ones in reverse order, hence
/// the swapped differences. `$r` and `$s` are the lanes of `$parent` with its
/// root.
///
/// A macro: a function is out of line at opt-level `z`, where the vectors
/// would go through memory.
macro_rules! inverse_pair {
    ($x:expr, $parent:expr, $halves:expr, $r:literal, $s:literal) => {{
        let [a, b, c, d] = $x;
        let (x, y) = (vaddq_s32(a, b), vaddq_s32(c, d));
        let z = mul_root::<2, 3>(vsubq_s32(b, a), $halves);
        let w = mul_root::<0, 1>(vsubq_s32(d, c), $halves);
        [
            vaddq_s32(x, y),
            vaddq_s32(z, w),
            mul_root::<$r, $s>(vsubq_s32(y, x), $parent),
            mul_root::<$r, $s>(vsubq_s32(w, z), $parent),
        ]
    }};
}

/// The inverse layers of the spans `LEN` and `2 * LEN`.
#[inline]
#[target_feature(enable = "neon")]
fn inverse_layers<const LEN: usize>(poly: &mut Poly) {
    let groups = const { N / (4 * LEN) };
    let roots = PAIRS[groups..2 * groups].iter().rev();
    for (group, [parent, halves]) in poly.0.chunks_exact_mut(4 * LEN).zip(roots) {
        let (parent, halves) = (load(parent), load(halves));
        map_quarters::<LEN>(group, |x| inverse_pair!(x, parent, halves, 0, 1));
    }
}

#[inline(always)]
pub(super) fn forward(_: Neon, poly: &mut Poly) {
    // SAFETY: The token proves that the processor supports NEON.
    unsafe { forward_unchecked(poly) }
}

// SAFETY: The caller must ensure this CPU supports NEON. All accesses use
// disjoint in-bounds slices.
#[target_feature(enable = "neon")]
unsafe fn forward_unchecked(poly: &mut Poly) {
    // Each centered root product has magnitude < q. Starting from canonical
    // input, eight butterflies stay below 9*q.
    forward_layers::<64>(poly);
    forward_layers::<16>(poly);
    forward_layers::<4>(poly);
    // Register transpose in the reverse order of the inverse kernel: two
    // length-2 butterflies per half, then four independent adjacent pairs.
    for ((group, r2), r1) in poly
        .0
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(&FWD2)
        .zip(&FWD1)
    {
        let [lo, hi] = group.as_chunks_mut::<4>().0 else {
            unreachable!()
        };
        let a = vreinterpretq_s64_s32(load(lo));
        let b = vreinterpretq_s64_s32(load(hi));
        let x = vreinterpretq_s32_s64(vuzp1q_s64(a, b));
        let y = vreinterpretq_s32_s64(vuzp2q_s64(a, b));
        let t = mul_roots(y, r2);
        let sum = vreinterpretq_s64_s32(vaddq_s32(x, t));
        let diff = vreinterpretq_s64_s32(vsubq_s32(x, t));
        let a = vreinterpretq_s32_s64(vzip1q_s64(sum, diff));
        let b = vreinterpretq_s32_s64(vzip2q_s64(sum, diff));
        let x = vuzp1q_s32(a, b);
        let t = mul_roots(vuzp2q_s32(a, b), r1);
        let sum = canonicalize_forward(vaddq_s32(x, t));
        let diff = canonicalize_forward(vsubq_s32(x, t));
        store(lo, vzip1q_s32(sum, diff));
        store(hi, vzip2q_s32(sum, diff));
    }
}

#[inline(always)]
pub(super) fn inverse_product(_: Neon, poly: &mut Poly) {
    // SAFETY: The token proves that the processor supports NEON.
    unsafe { inverse_unchecked::<false>(poly) }
}

// Entered through `inverse_product`, and from `product_unchecked`, which is
// compiled for the same feature and so needs no `unsafe` for the call.
#[target_feature(enable = "neon")]
fn inverse_unchecked<const CENTERED: bool>(poly: &mut Poly) {
    // Unzip four adjacent butterflies, then interleave their sums and
    // differences for length 2. Keeping both stages in registers avoids
    // a second read/write of the polynomial. Input residues are canonical;
    // even eight unreduced sums stay below 256*q < 2^31. Every root
    // product returns to (-q,q); only the final scale must be canonical.
    for ((group, r1), r2) in poly
        .0
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(&INV1)
        .zip(&INV2)
    {
        let [lo, hi] = group.as_chunks_mut::<4>().0 else {
            unreachable!()
        };
        let a = load(lo);
        let b = load(hi);
        let even = vuzp1q_s32(a, b);
        let odd = vuzp2q_s32(a, b);
        let sum = vaddq_s32(even, odd);
        let diff = mul_roots(vsubq_s32(even, odd), r1);
        let a = vreinterpretq_s64_s32(vzip1q_s32(sum, diff));
        let b = vreinterpretq_s64_s32(vzip2q_s32(sum, diff));
        let x = vreinterpretq_s32_s64(vuzp1q_s64(a, b));
        let y = vreinterpretq_s32_s64(vuzp2q_s64(a, b));
        let sum = vreinterpretq_s64_s32(vaddq_s32(x, y));
        let diff = vreinterpretq_s64_s32(mul_roots(vsubq_s32(x, y), r2));
        store(lo, vreinterpretq_s32_s64(vzip1q_s64(sum, diff)));
        store(hi, vreinterpretq_s32_s64(vzip2q_s64(sum, diff)));
    }
    inverse_layers::<4>(poly);
    inverse_layers::<16>(poly);
    // The last two layers, with the final scaling merged into the root of the
    // last one.
    const LAST: [i32; 4] = {
        let [scale, scale_scaled] = twiddle(INVERSE_SCALE);
        let [root, root_scaled] = scaled(PAIRS[1][0][0] as i64 * scale as i64 % Q as i64);
        [scale, scale_scaled, root, root_scaled]
    };
    let (last, halves) = (load(&LAST), load(&PAIRS[1][1]));
    map_quarters::<{ N / 4 }>(&mut poly.0, |x| {
        let [a, b, c, d] = inverse_pair!(x, last, halves, 2, 3);
        let (a, b) = (mul_root::<0, 1>(a, last), mul_root::<0, 1>(b, last));
        if CENTERED {
            [a, b, c, d]
        } else {
            [
                nonnegative(a),
                nonnegative(b),
                nonnegative(c),
                nonnegative(d),
            ]
        }
    });
}

#[inline(always)]
pub(super) fn row_product<const L: usize>(
    _: Neon,
    out: &mut Poly,
    row: &[Poly; L],
    v: &[Poly; L],
    subtract: Option<(&Poly, &Poly)>,
) {
    // SAFETY: The token proves NEON support; all references are to complete
    // polynomials.
    unsafe { row_product_unchecked(out, row, v, subtract) }
}

// SAFETY: The caller must ensure NEON support. Each vector is read or
// written through an in-bounds four-coefficient slice, with exclusive output.
#[target_feature(enable = "neon")]
unsafe fn row_product_unchecked<const L: usize>(
    out: &mut Poly,
    row: &[Poly; L],
    v: &[Poly; L],
    subtract: Option<(&Poly, &Poly)>,
) {
    for (i, dst) in out.0.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (mut lo, mut hi) = (vdupq_n_s64(0), vdupq_n_s64(0));
        for (a, b) in row.iter().zip(v) {
            let x = load(&a.0.as_chunks::<4>().0[i]);
            let y = load(&b.0.as_chunks::<4>().0[i]);
            lo = vmlal_s32(lo, vget_low_s32(x), vget_low_s32(y));
            hi = vmlal_high_s32(hi, x, y);
        }
        if let Some((a, b)) = subtract {
            let x = load(&a.0.as_chunks::<4>().0[i]);
            let y = load(&b.0.as_chunks::<4>().0[i]);
            lo = vmlsl_s32(lo, vget_low_s32(x), vget_low_s32(y));
            hi = vmlsl_high_s32(hi, x, y);
        }
        let lo = vreinterpretq_s32_s64(lo);
        let hi = vreinterpretq_s32_s64(hi);
        let m = vmulq_n_s32(vuzp1q_s32(lo, hi), QINV);
        // The low words of sum and m*q agree. Their high-word difference
        // is therefore exact. SQDMULH cannot saturate with multiplier q.
        let corr = vshrq_n_s32::<1>(vqdmulhq_n_s32(m, Q));
        store(dst, nonnegative(vsubq_s32(vuzp2q_s32(lo, hi), corr)));
    }
}

#[inline(always)]
pub(super) fn product(_: Neon, out: &mut Poly, a: &Poly, b: &Poly) {
    // SAFETY: The token proves that the processor supports NEON.
    unsafe { product_unchecked(out, a, b) }
}

// From products below 0.502*q the sums of the inverse transform stay below
// 256*0.502*q < 0.252*2^32. SQRDMULH then estimates the quotients of the final
// products with an error below 1/2 + 0.252, which leaves less than 0.76*q.
//
// SAFETY: The caller must ensure this CPU supports NEON. The output slice is
// exclusively borrowed.
#[target_feature(enable = "neon")]
unsafe fn product_unchecked(out: &mut Poly, a: &Poly, b: &Poly) {
    let (a, _) = a.0.as_chunks::<4>();
    let (b, _) = b.0.as_chunks::<4>();
    for ((out, a), b) in out.0.as_chunks_mut::<4>().0.iter_mut().zip(a).zip(b) {
        store(out, mul(load(a), load(b)));
    }
    inverse_unchecked::<true>(out);
}

#[inline(always)]
pub(super) fn sample_matrix_block(
    _: Neon,
    out: &mut [i32],
    bytes: &[u8; crate::keccak::RATE_128],
) -> usize {
    // SAFETY: The token proves that the processor supports NEON.
    unsafe { sample_matrix_block_unchecked(out, bytes) }
}

// SAFETY: The caller must ensure NEON support. Loads stay within a 24-byte
// input group; `store` receives disjoint four-word slices of the output.
#[target_feature(enable = "neon")]
unsafe fn sample_matrix_block_unchecked(
    out: &mut [i32],
    bytes: &[u8; crate::keccak::RATE_128],
) -> usize {
    const LO: [u8; 16] = [0, 1, 2, 255, 3, 4, 5, 255, 6, 7, 8, 255, 9, 10, 11, 255];
    const HI: [u8; 16] = [4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255, 13, 14, 15, 255];
    let (lo, hi) = (crate::neon::load(&LO), crate::neon::load(&HI));
    let mask = vdupq_n_s32(0x7fffff);
    let mut used = 0;
    for group in bytes.as_chunks::<24>().0 {
        let tail = &mut out[used..];
        if tail.is_empty() {
            break;
        }
        if let Some(dst) = tail.first_chunk_mut::<8>() {
            let a = crate::neon::load(group.first_chunk::<16>().expect("24-byte group"));
            let b = crate::neon::load(group.last_chunk::<16>().expect("24-byte group"));
            let a = vandq_s32(vreinterpretq_s32_u8(vqtbl1q_u8(a, lo)), mask);
            let b = vandq_s32(vreinterpretq_s32_u8(vqtbl1q_u8(b, hi)), mask);
            if vmaxvq_s32(vmaxq_s32(a, b)) < Q {
                let [left, right] = dst.as_chunks_mut::<4>().0 else {
                    unreachable!()
                };
                store(left, a);
                store(right, b);
                used += 8;
                continue;
            }
        }
        used += accept_candidates(tail, matrix_candidates(group));
    }
    used
}
