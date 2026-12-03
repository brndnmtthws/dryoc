//! AVX2 forward and inverse NTT using the portable Montgomery butterflies.
//!
//! The five wide stages share one out-of-line loop per transform. At lengths
//! 4, 2 and 1, fixing the width lets LLVM vectorize across butterfly groups.
//! All lengths and root indices are public. The caller wipes its polynomial
//! on drop. Intermediate coefficients stay in registers and spill slots.

use super::arith::{INVERSE_SCALE, N, Poly, forward_stage, inverse_stage, mul};
use crate::x86_64::Avx2;

#[inline(never)]
#[target_feature(enable = "avx2")]
fn forward_wide(poly: &mut Poly, len: usize) {
    forward_stage(poly, len);
}

#[inline(always)]
pub(super) fn forward(_: Avx2, poly: &mut Poly) {
    // SAFETY: The token proves this CPU supports AVX2.
    unsafe { forward_unchecked(poly) }
}

// SAFETY: The caller must ensure AVX2 is available.
#[target_feature(enable = "avx2")]
unsafe fn forward_unchecked(poly: &mut Poly) {
    let mut len = N / 2;
    while len >= 8 {
        forward_wide(poly, len);
        len >>= 1;
    }
    forward_stage(poly, 4);
    forward_stage(poly, 2);
    forward_stage(poly, 1);
}

#[inline(never)]
#[target_feature(enable = "avx2")]
fn inverse_wide(poly: &mut Poly, len: usize) {
    inverse_stage(poly, len);
}

#[inline(always)]
pub(super) fn inverse_product(_: Avx2, poly: &mut Poly) {
    // SAFETY: The token proves this CPU supports AVX2.
    unsafe { inverse_product_unchecked(poly) }
}

// SAFETY: The caller must ensure AVX2 is available.
#[target_feature(enable = "avx2")]
unsafe fn inverse_product_unchecked(poly: &mut Poly) {
    inverse_stage(poly, 1);
    inverse_stage(poly, 2);
    inverse_stage(poly, 4);
    let mut len = 8;
    while len < N {
        inverse_wide(poly, len);
        len <<= 1;
    }
    for x in &mut poly.0 {
        *x = mul(*x, INVERSE_SCALE);
    }
}
