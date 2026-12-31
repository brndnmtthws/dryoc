//! The basepoint multiplication with AVX2, on CPUs without AVX-512IFMA. A point
//! is `(X, Y, Z, T)` in the four elements of a [`Lanes`], so each mixed
//! addition is two products.

use core::arch::x86_64::{
    _mm256_add_epi64, _mm256_and_si256, _mm256_blend_epi32, _mm256_blendv_epi8, _mm256_cmpeq_epi64,
    _mm256_or_si256, _mm256_permute2x128_si256, _mm256_set1_epi64x, _mm256_setr_epi64x,
    _mm256_setzero_si256, _mm256_sub_epi64, _mm256_unpackhi_epi64, _mm256_unpacklo_epi64,
};

use zeroize::Zeroize;

use super::{Niels, Point, TABLES, magnitude_and_sign, radix16};
use crate::fe25519::MASK51;
use crate::fe25519::avx2::{Lanes, mul, perm, set_radix51, signed_sum};
use crate::x86_64::{Avx2, load_words, store_words};

/// The memory operands of the products: every copy of the kernel's state whose
/// address leaves it.
#[derive(Zeroize)]
struct Work {
    left: Lanes,
    right: Lanes,
    products: Lanes,
    scratch: Lanes,
}

/// Sets `$lanes` to `(y + x, y - x, 2, 2 d x y)` of `[$digit * 256^k] B` for
/// `$digit` in `-8..=8` and the `k`th row of the table.
///
/// Every entry is read whatever the digit, and the masks from vector compares
/// choose among them. A macro for the same reason as those of `fe25519::avx2`.
macro_rules! select {
    ($lanes:expr, $row:expr, $digit:expr) => {{
        let row: &[Niels; 8] = $row;
        let (magnitude, negate) = magnitude_and_sign($digit);
        let mut magnitude = _mm256_set1_epi64x(i64::from(magnitude));
        let mut negate = _mm256_set1_epi64x(negate as i64);
        // Hide that every element is the same and that `negate` has only two
        // values: a choice between vectors by a single condition compiles to
        // a branch, as x86-64 has no conditional move for them.
        // SAFETY: the empty template leaves both initialized registers
        // unchanged and touches no memory, stack or flags, and the enclosing
        // function is compiled for AVX2.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(ymm_reg) magnitude,
                inout(ymm_reg) negate,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        // Limbs 0 to 3 of each coordinate, and limb 4 of all three. The
        // identity is (1, 1, 0).
        let one = _mm256_setr_epi64x(1, 0, 0, 0);
        let mut plus = _mm256_and_si256(
            _mm256_cmpeq_epi64(magnitude, _mm256_setzero_si256()),
            one,
        );
        let mut minus = plus;
        let mut xy2d = _mm256_setzero_si256();
        let mut top = _mm256_setzero_si256();
        for (j, entry) in row.iter().enumerate() {
            let hit = _mm256_cmpeq_epi64(magnitude, _mm256_set1_epi64x(j as i64 + 1));
            let (p, m, d) = (&entry.y_plus_x.0, &entry.y_minus_x.0, &entry.xy2d.0);
            let limb4 = _mm256_setr_epi64x(p[4] as i64, m[4] as i64, 0, d[4] as i64);
            let masked = |v| _mm256_and_si256(hit, v);
            plus = _mm256_or_si256(plus, masked(load_words(p.first_chunk().unwrap())));
            minus = _mm256_or_si256(minus, masked(load_words(m.first_chunk().unwrap())));
            xy2d = _mm256_or_si256(xy2d, masked(load_words(d.first_chunk().unwrap())));
            top = _mm256_or_si256(top, masked(limb4));
        }
        // Transposed to one vector per limb, in the order (+, -, 2, d).
        let two = _mm256_add_epi64(one, one);
        let pm02 = _mm256_unpacklo_epi64(plus, minus);
        let pm13 = _mm256_unpackhi_epi64(plus, minus);
        let zd02 = _mm256_unpacklo_epi64(two, xy2d);
        let zd13 = _mm256_unpackhi_epi64(two, xy2d);
        let limbs = [
            _mm256_permute2x128_si256::<0x20>(pm02, zd02),
            _mm256_permute2x128_si256::<0x20>(pm13, zd13),
            _mm256_permute2x128_si256::<0x31>(pm02, zd02),
            _mm256_permute2x128_si256::<0x31>(pm13, zd13),
            top,
        ];
        // The negative of a point swaps the first two and negates 2 d x y.
        for (i, &v) in limbs.iter().enumerate() {
            let two_p = _mm256_set1_epi64x(2 * (MASK51 - if i == 0 { 18 } else { 0 }) as i64);
            let swapped = perm!(v; 1, 0, 2, 3);
            let negative = _mm256_blend_epi32::<0b1100_0000>(swapped, _mm256_sub_epi64(two_p, v));
            set_radix51!($lanes, i, _mm256_blendv_epi8(v, negative, negate));
        }
    }};
}

/// `point += w.right`, a table entry as [`select!`] sets it.
#[inline]
#[target_feature(enable = "avx2")]
fn add_selected(point: &mut Lanes, w: &mut Work) {
    // (Y + X, Y - X, Z, T) * (y + x, y - x, 2, 2 d x y) = (PP, MM, ZZ, TT).
    for i in 0..10 {
        let v = load_words(&point.0[i]);
        let yx = signed_sum!(i, perm!(v; 1, 1, 2, 3), perm!(v; 0, 0, 2, 3), 0b0000_1100);
        store_words(&mut w.left.0[i], _mm256_blend_epi32::<0b1111_0000>(yx, v));
    }
    mul(&mut w.products, &w.left, &w.right, &mut w.scratch);

    // (E, H, F, G) = (PP - MM, PP + MM, ZZ - TT, ZZ + TT), and
    // (E, H, F, E) * (F, G, G, H) = (X, Y, Z, T).
    for i in 0..10 {
        let v = load_words(&w.products.0[i]);
        let l = _mm256_unpacklo_epi64(v, v);
        let r = _mm256_unpackhi_epi64(v, v);
        let ehfg = signed_sum!(i, l, r, 0b0011_0011);
        store_words(&mut w.left.0[i], perm!(ehfg; 0, 1, 2, 0));
        store_words(&mut w.right.0[i], perm!(ehfg; 2, 3, 3, 1));
    }
    mul(point, &w.left, &w.right, &mut w.scratch);
}

/// Everything that reaches memory by reference is wiped, except the point it
/// returns, which the caller wipes.
#[target_feature(enable = "avx2")]
fn mul_base_unchecked(scalar: &[u8; 32]) -> Point {
    let mut digits = [0i8; 64];
    radix16(scalar, &mut digits);
    let mut identity = Lanes::ZERO;
    identity.0[0] = [0, 1, 1, 0];
    // The sums over the odd and over the even digits.
    let mut sums = [identity; 2];
    let mut w = Work {
        left: Lanes::ZERO,
        right: Lanes::ZERO,
        products: Lanes::ZERO,
        scratch: Lanes::ZERO,
    };
    for (row, digit) in TABLES.base.iter().zip(digits.as_chunks::<2>().0) {
        select!(w.right, row, digit[1]);
        add_selected(&mut sums[0], &mut w);
        select!(w.right, row, digit[0]);
        add_selected(&mut sums[1], &mut w);
    }
    // Written out: `map` is out of line at opt-level `z` and would return the
    // points in memory.
    let [odd, even] = [
        Point {
            x: sums[0].get(0),
            y: sums[0].get(1),
            z: sums[0].get(2),
            t: sums[0].get(3),
        },
        Point {
            x: sums[1].get(0),
            y: sums[1].get(1),
            z: sums[1].get(2),
            t: sums[1].get(3),
        },
    ];
    w.zeroize();
    sums.zeroize();
    digits.zeroize();
    odd.to_projective()
        .double()
        .double()
        .double()
        .double_extended()
        .add_projective_niels(&even.to_projective_niels())
}

/// [`mul_base_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
pub(super) fn mul_base(_: Avx2, scalar: &[u8; 32]) -> Point {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`, the
    // feature the kernel is compiled for.
    unsafe { mul_base_unchecked(scalar) }
}
