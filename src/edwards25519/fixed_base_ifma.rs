//! Two fixed-base Edwards accumulators in one AVX-512 register per limb.
//! The low half holds `(X,Y,Z,T)` for the odd digits, the high half for the
//! even digits. Each mixed addition is two groups of eight field products.

use core::arch::x86_64::*;

use zeroize::Zeroize;

use super::{Niels, Point, TABLES, radix16, select};
use crate::fe25519::Fe;
use crate::fe25519::ifma::{MASK51, carry, column, limbs, mul_add, perm, times19};
use crate::x86_64::{Avx512Ifma, store_words512};

/// Computes `L + R` or `L - R` lane-wise on weakly reduced operands, adding
/// `2p` in the subtracting lanes first. Both results are below 2^53 per
/// limb; one carry pass makes them valid IFMA inputs (below 2^52).
macro_rules! signed_sum {
    ($i:ident, $l:expr, $r:expr, $neg:literal) => {{
        let bias = _mm512_set1_epi64((2 * (MASK51 - if $i == 0 { 18 } else { 0 })) as i64);
        let r = $r;
        _mm512_add_epi64($l, _mm512_mask_sub_epi64(r, $neg, bias, r))
    }};
}

#[target_feature(enable = "avx512f,avx512ifma")]
fn mul_base_unchecked(scalar: &[u8; 32]) -> Point {
    let mut digits = [0i8; 64];
    radix16(scalar, &mut digits);
    let mut entry = Niels::IDENTITY;
    let mut points = limbs!(i => {
        let one = i64::from(i == 0);
        _mm512_setr_epi64(0, one, one, 0, 0, one, one, 0)
    });
    let zero = [_mm512_setzero_si512(); 5];
    for (row, digit) in TABLES.base.iter().zip(digits.as_chunks::<2>().0) {
        // Each row is scanned at public addresses by the constant-time
        // selector. Only its output `entry`, and `digits`, cross call
        // boundaries by reference.
        let odd = select::<Fe>(row, digit[1], &mut entry);
        let even = select::<Fe>(row, digit[0], &mut entry);
        let table = limbs!(i => {
            let two = 2 * i64::from(i == 0);
            _mm512_setr_epi64(
                odd.y_plus_x.0[i] as i64, odd.y_minus_x.0[i] as i64, two, odd.xy2d.0[i] as i64,
                even.y_plus_x.0[i] as i64, even.y_minus_x.0[i] as i64, two, even.xy2d.0[i] as i64,
            )
        });
        // (Y+X, Y-X, Z, T) * (y+x, y-x, 2, 2dxy) = (PP, MM, ZZ, TT).
        let first = carry!(limbs!(i => signed_sum!(i,
            perm!(points[i]; 1, 1, 2, 3), _mm512_maskz_permutex_epi64::<0>(0x33, points[i]), 0x22)));
        let p = mul_add!(first, table, zero);
        // (E,H,F,G) = (PP-MM, PP+MM, ZZ-TT, ZZ+TT).
        let ehfg = carry!(limbs!(i => signed_sum!(i,
            perm!(p[i]; 0, 0, 2, 2), perm!(p[i]; 1, 1, 3, 3), 0x55)));
        let lhs = limbs!(i => perm!(ehfg[i]; 0, 1, 2, 0));
        let rhs = limbs!(i => perm!(ehfg[i]; 2, 3, 3, 1));
        points = mul_add!(lhs, rhs, zero);
    }
    // Transpose the two completed points once. `store_words512` inlines;
    // the lane temporaries are register values or compiler spill slots.
    let mut odd = Point::<Fe>::IDENTITY;
    let mut even = Point::<Fe>::IDENTITY;
    for (i, &v) in points.iter().enumerate() {
        let mut words = [0; 8];
        store_words512(&mut words, v);
        [
            odd.x.0[i],
            odd.y.0[i],
            odd.z.0[i],
            odd.t.0[i],
            even.x.0[i],
            even.y.0[i],
            even.z.0[i],
            even.t.0[i],
        ] = words;
    }
    entry.zeroize();
    digits.zeroize();
    odd.to_projective()
        .double()
        .double()
        .double()
        .double_extended()
        .add_projective_niels(&even.to_projective_niels())
}

#[inline(always)]
pub(super) fn mul_base(_: Avx512Ifma, scalar: &[u8; 32]) -> Point {
    // SAFETY: the token proves AVX-512F, AVX-512IFMA and AVX2 support.
    unsafe { mul_base_unchecked(scalar) }
}
