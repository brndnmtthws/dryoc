//! The X25519 ladder with AVX2, on CPUs without AVX-512IFMA. Every step is
//! three products of four field elements each ([`avx2`](super::avx2)), the
//! second of them a square.

use core::arch::x86_64::{
    _mm256_blend_epi32, _mm256_blendv_epi8, _mm256_set1_epi64x, _mm256_setr_epi64x,
    _mm256_slli_epi64, _mm256_unpackhi_epi64, _mm256_unpacklo_epi64,
};

use zeroize::Zeroize;

use super::Fe;
use super::avx2::{Lanes, mul, mul_add, perm, set_radix51, signed_sum, square, sub};
use crate::constant_time::ct_mask;
use crate::scalarmult_curve25519::clamp_scalar;
use crate::x86_64::{Avx2, load_words, store_words};

/// The memory operands of the products: every copy of the ladder's state whose
/// address leaves it.
#[derive(Zeroize)]
struct Work {
    /// `(X2, Z2, X3, Z3)`.
    xz: Lanes,
    left: Lanes,
    right: Lanes,
    products: Lanes,
    squares: Lanes,
    scratch: Lanes,
}

/// `(X : Z)` of `[n] p` for the clamped `n`, by the RFC 7748 ladder. The
/// coordinates are not those of the other ladders: a doubling here
/// returns four times the usual `X` and `Z`.
///
/// Everything that reaches memory by reference is wiped: the clamped scalar
/// and `Work`. The caller wipes `out`. The vectors between the products are
/// register values or compiler spill slots.
#[target_feature(enable = "avx2")]
fn ladder_xz_unchecked(n: &[u8; 32], p: &[u8; 32], out: &mut (Fe, Fe)) {
    let mut clamped = *n;
    clamp_scalar(&mut clamped);
    let u = Fe::from_bytes(p); // Ignores the top bit per RFC 7748.
    let mut w = Work {
        xz: Lanes::ZERO,
        left: Lanes::ZERO,
        right: Lanes::ZERO,
        products: Lanes::ZERO,
        squares: Lanes::ZERO,
        scratch: Lanes::ZERO,
    };
    // (1, -, 1, X1), for the third product.
    let mut ones_x1 = Lanes::ZERO;
    for (i, &limb) in u.0.iter().enumerate() {
        let one = i64::from(i == 0);
        set_radix51!(w.xz, i, _mm256_setr_epi64x(one, 0, limb as i64, one));
        set_radix51!(ones_x1, i, _mm256_setr_epi64x(one, 0, one, limb as i64));
    }

    let mut swap = 0;
    // The three low bits of a clamped scalar are zero, so the last three steps
    // are only doublings of (X2 : Z2).
    for t in (3..255).rev() {
        let bit = (clamped[t >> 3] >> (t & 7)) & 1;
        // Swap (X2, Z2) with (X3, Z3) using a mask, never a branch.
        let mask = _mm256_set1_epi64x(ct_mask(swap ^ bit) as i64);
        swap = bit;

        // (A, B, C, D) = (X2 + Z2, X2 - Z2, X3 + Z3, X3 - Z3), and
        // (A, B, C, D) * (A, B, B, A) = (AA, BB, CB, DA).
        for i in 0..10 {
            let v = load_words(&w.xz.0[i]);
            let v = _mm256_blendv_epi8(v, perm!(v; 2, 3, 0, 1), mask);
            let x = _mm256_unpacklo_epi64(v, v);
            let z = _mm256_unpackhi_epi64(v, v);
            let abcd = signed_sum!(i, x, z, 0b1100_1100);
            store_words(&mut w.left.0[i], abcd);
            store_words(&mut w.right.0[i], perm!(abcd; 0, 1, 1, 0));
        }
        mul(&mut w.products, &w.left, &w.right, &mut w.scratch);

        // (AA + BB, E, CB + DA, CB - DA)^2 with E = AA - BB. The first two are
        // for 4 AA BB = (AA + BB)^2 - E^2. The last one's sign does not matter.
        for i in 0..10 {
            let v = load_words(&w.products.0[i]);
            let l = _mm256_unpacklo_epi64(v, v);
            let r = _mm256_unpackhi_epi64(v, v);
            store_words(&mut w.left.0[i], signed_sum!(i, l, r, 0b1100_1100));
        }
        square(&mut w.squares, &w.left, &mut w.scratch);

        // X2 = 4 AA BB, Z2 = 4 E (BB + 121666 E), X3 = (CB + DA)^2 and
        // Z3 = X1 (CB - DA)^2, as
        // (4 AA BB, 4 E, X3, (CB - DA)^2) * (1, BB, 1, X1) + (0, 4 * 121666
        // E^2, 0, 0).
        for i in 0..10 {
            let v = load_words(&w.squares.0[i]);
            let x2 = sub!(i, v, _mm256_unpackhi_epi64(v, v));
            let e4 = _mm256_slli_epi64::<2>(load_words(&w.left.0[i]));
            let left = _mm256_blend_epi32::<0b0000_1100>(x2, e4);
            store_words(&mut w.left.0[i], _mm256_blend_epi32::<0b1111_0000>(left, v));
            let right = _mm256_blend_epi32::<0b0000_1100>(
                load_words(&ones_x1.0[i]),
                load_words(&w.products.0[i]),
            );
            store_words(&mut w.right.0[i], right);
        }
        mul_add(&mut w.xz, &w.left, &w.right, &w.squares, &mut w.scratch);
    }
    let mask = _mm256_set1_epi64x(ct_mask(swap) as i64);
    for limbs in &mut w.xz.0 {
        let v = load_words(limbs);
        store_words(limbs, _mm256_blendv_epi8(v, perm!(v; 2, 3, 0, 1), mask));
    }
    out.0 = w.xz.get(0);
    out.1 = w.xz.get(1);
    for _ in 0..3 {
        let aa = out.0.add(&out.1).square();
        let bb = out.0.sub(&out.1).square();
        let e = aa.sub(&bb);
        out.0 = aa.mul(&bb);
        out.1 = e.mul(&e.mul_121666_add(&bb));
    }
    w.zeroize();
    clamped.zeroize();
}

#[inline(always)]
pub(crate) fn ladder_xz(_: Avx2, n: &[u8; 32], p: &[u8; 32], out: &mut (Fe, Fe)) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`, the
    // feature the ladder is compiled for.
    unsafe { ladder_xz_unchecked(n, p, out) }
}
