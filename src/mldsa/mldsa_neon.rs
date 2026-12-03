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

#[inline]
#[target_feature(enable = "neon")]
fn nonnegative(x: int32x4_t) -> int32x4_t {
    vaddq_s32(x, vandq_s32(vshrq_n_s32::<31>(x), vdupq_n_s32(Q)))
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
    nonnegative(vhsubq_s32(xy, correction))
}

// For a known Montgomery root, convert once to its ordinary representative
// and the nearest integer to 2^31 * root/q. SQRDMULH then estimates the
// quotient of x*root/q with error at most 1/2 + |x|/2^32 < 1. Thus the
// multiply-subtract modulo 2^32 leaves the exact residue in (-q, q).
const fn twiddle(mont: i32) -> [i32; 2] {
    let q = Q as i64;
    let r_inv = q + ((1 - q * QINV as i64) >> 32);
    let root = mont as i64 * r_inv % q;
    [root as i32, (((root << 31) + q / 2) / q) as i32]
}

const TWIDDLES: [[i32; 2]; 64] = {
    let mut out = [[0; 2]; 64];
    let mut i = 0;
    while i < out.len() {
        out[i] = twiddle(ZETAS[i]);
        i += 1;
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

#[inline]
#[target_feature(enable = "neon")]
fn mul_root_centered(x: int32x4_t, root: i32, scaled: i32) -> int32x4_t {
    let quot = vqrdmulhq_n_s32(x, scaled);
    vmlsq_n_s32(vmulq_n_s32(x, root), quot, Q)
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
    let mut len = N / 2;
    while len >= 4 {
        let groups = N / (2 * len);
        for (group, &[root, scaled]) in poly
            .0
            .chunks_exact_mut(2 * len)
            .zip(&TWIDDLES[groups..2 * groups])
        {
            let (left, right) = group.split_at_mut(len);
            for (left, right) in left
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(right.as_chunks_mut::<4>().0)
            {
                let x = load(left);
                // Each centered root product has magnitude < q. Starting
                // from canonical input, eight butterflies stay below 9*q.
                let t = mul_root_centered(load(right), root, scaled);
                store(right, vsubq_s32(x, t));
                store(left, vaddq_s32(x, t));
            }
        }
        len >>= 1;
    }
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
    unsafe { inverse_product_unchecked(poly) }
}

// SAFETY: The caller must ensure this CPU supports NEON. All accesses use
// disjoint in-bounds slices.
#[target_feature(enable = "neon")]
unsafe fn inverse_product_unchecked(poly: &mut Poly) {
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
    // Fuse lengths len and 2*len. Stage one consumes consecutive pairs
    // of roots in reverse order; stage two uses their parent. Preserve the
    // same lazy bounds as the separate stages without storing intermediates.
    let mut len = 4;
    while len < N {
        let groups = N / (4 * len);
        for (i, group) in poly.0.chunks_exact_mut(4 * len).enumerate() {
            let parent = 2 * groups - 1 - i;
            let [r0, s0] = TWIDDLES[2 * parent + 1];
            let [r1, s1] = TWIDDLES[2 * parent];
            let [r2, s2] = TWIDDLES[parent];
            let (ab, cd) = group.split_at_mut(2 * len);
            let (a, b) = ab.split_at_mut(len);
            let (c, d) = cd.split_at_mut(len);
            for (((a, b), c), d) in a
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(b.as_chunks_mut::<4>().0)
                .zip(c.as_chunks_mut::<4>().0)
                .zip(d.as_chunks_mut::<4>().0)
            {
                let (x, y, z, w) = (load(a), load(b), load(c), load(d));
                let ab = vaddq_s32(x, y);
                let cd = vaddq_s32(z, w);
                let dab = mul_root_centered(vsubq_s32(x, y), -r0, -s0);
                let dcd = mul_root_centered(vsubq_s32(z, w), -r1, -s1);
                store(a, vaddq_s32(ab, cd));
                store(b, vaddq_s32(dab, dcd));
                store(c, mul_root_centered(vsubq_s32(ab, cd), -r2, -s2));
                store(d, mul_root_centered(vsubq_s32(dab, dcd), -r2, -s2));
            }
        }
        len *= 4;
    }
    let [root, scaled] = const { twiddle(INVERSE_SCALE) };
    for words in poly.0.as_chunks_mut::<4>().0 {
        store(
            words,
            nonnegative(mul_root_centered(load(words), root, scaled)),
        );
    }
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
pub(super) fn multiply(_: Neon, out: &mut Poly, a: &Poly, b: &Poly) {
    // SAFETY: The token proves that the processor supports NEON.
    unsafe { multiply_unchecked(out, a, b) }
}

// SAFETY: The caller must ensure this CPU supports NEON. The output slice is
// exclusively borrowed.
#[target_feature(enable = "neon")]
unsafe fn multiply_unchecked(out: &mut Poly, a: &Poly, b: &Poly) {
    let (a, _) = a.0.as_chunks::<4>();
    let (b, _) = b.0.as_chunks::<4>();
    for ((out, a), b) in out.0.as_chunks_mut::<4>().0.iter_mut().zip(a).zip(b) {
        store(out, mul(load(a), load(b)));
    }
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

#[inline(always)]
pub(super) fn prepare_routes<const BITS: i32>(_: Neon, keys: &mut [u16]) -> u16 {
    // SAFETY: The token proves NEON support. Inputs remain exclusively
    // borrowed.
    unsafe { prepare_routes_unchecked::<BITS>(keys) }
}

// SAFETY: The caller must ensure NEON support. Each load/store addresses
// one complete group of eight u16 keys, which the caller wipes on drop.
#[target_feature(enable = "neon")]
unsafe fn prepare_routes_unchecked<const BITS: i32>(keys: &mut [u16]) -> u16 {
    let (blocks, tail) = keys.as_chunks_mut::<8>();
    assert!(tail.is_empty()); // all budgets are powers of two >= 8
    let zero = vdupq_n_u16(0);
    let mut carry = zero;
    for block in blocks {
        // SAFETY: block contains exactly eight initialized u16s.
        let k = unsafe { vld1q_u16(block.as_ptr()) };
        // One flag per byte. Multiplication by repeated 0x01 sums the
        // lower bytes into each byte: every inclusive count is <= 8, so
        // no carry crosses a lane. Shift by one byte for exclusive counts.
        let flags = vshrn_n_u16::<8>(k);
        let flags = vshr_n_u8::<7>(flags);
        let prefix =
            vget_lane_u64::<0>(vreinterpret_u64_u8(flags)).wrapping_mul(0x0101_0101_0101_0101);
        let local = vmovl_u8(vreinterpret_u8_u64(vcreate_u64(prefix << 8)));
        let distances = vaddq_u16(carry, local);
        carry = vaddq_u16(carry, vdupq_n_u16((prefix >> 56) as u16));
        let route = vorrq_u16(k, vshlq_n_u16::<BITS>(distances));
        // SAFETY: block is exclusively borrowed for eight writable u16s.
        unsafe {
            vst1q_u16(
                block.as_mut_ptr(),
                vandq_u16(route, vcgezq_s16(vreinterpretq_s16_u16(k))),
            )
        };
    }
    vgetq_lane_u16::<0>(carry)
}
