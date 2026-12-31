//! Four Curve25519 field elements at once with AVX2, for the X25519 ladder and
//! the basepoint multiplication on CPUs without AVX-512IFMA.
//!
//! Elements use ten limbs of alternately 26 and 25 bits, limb `i` with weight
//! `2^ceil(25.5 i)`, as in ref10's `fe25519`: products of two limbs come from
//! `vpmuludq`, and a column of ten of them fits 64 bits. Limbs `2 i` and
//! `2 i + 1` together are limb `i` of [`Fe`].
//!
//! # Bounds
//!
//! A *carried* element, what [`mul`] and [`square`] return, has limbs below
//! `2^26 + 2^18` (even) and `2^25 + 2^18` (odd). A *sum* is `a + b` or
//! `a - b + 2p` of carried elements, with limbs below `3 * 2^26 + 2^18` and
//! `3 * 2^25 + 2^18` ([`Lanes::TWO_P`] is what keeps the difference positive).
//! Every operand may be a sum: the factors, of which the largest are 38 times
//! an odd limb in [`square`], stay below `38 * (3 * 2^25 + 2^18) < 2^32`, and
//! the columns below `125 * (3 * 2^26 + 2^18)^2 < 2^63`. The left operand of
//! [`mul`] and [`mul_add`] may be four times a sum if the right one is carried.
//!
//! The products are `asm!` blocks because the compiler turns the
//! multiplications by 19 into 64-bit ones and spills most of the operands,
//! which takes nearly twice as long. All of their operands are in memory, in
//! storage the callers wipe.

use core::arch::asm;

use zeroize::Zeroize;

use super::Fe;

const MASK25: u64 = (1 << 25) - 1;
pub(crate) const MASK26: u64 = (1 << 26) - 1;

/// Four field elements: `self.0[i][j]` is limb `i` of element `j`.
#[derive(Clone, Copy, Zeroize)]
#[repr(C, align(32))]
pub(crate) struct Lanes(pub(crate) [[u64; 4]; 10]);

/// The vector constants of the `asm!` blocks.
#[repr(C, align(32))]
struct Constants([[u64; 4]; 4]);

static CONSTANTS: Constants = Constants([
    [19; 4],
    [MASK26; 4],
    [MASK25; 4],
    // See `mul_add`.
    [0, 4 * 121666, 0, 0],
]);

impl Lanes {
    /// Limbs of `2p`, each at least that limb of a carried element.
    pub(crate) const TWO_P: [u64; 10] = {
        let mut limbs = [0; 10];
        let mut i = 0;
        while i < 10 {
            limbs[i] = 2 * if i % 2 == 0 { MASK26 } else { MASK25 };
            i += 1;
        }
        limbs[0] -= 2 * 18;
        limbs
    };
    pub(crate) const ZERO: Lanes = Lanes([[0; 4]; 10]);

    /// The carried element `j`.
    #[inline(always)]
    pub(crate) fn get(&self, j: usize) -> Fe {
        let l = &self.0;
        Fe([
            l[0][j] + (l[1][j] << 26),
            l[2][j] + (l[3][j] << 26),
            l[4][j] + (l[5][j] << 26),
            l[6][j] + (l[7][j] << 26),
            l[8][j] + (l[9][j] << 26),
        ])
        .reduce()
    }
}

// The helpers below are macros, not functions, because a `#[target_feature]`
// function cannot be `#[inline(always)]`: out of line at opt-level `z`, it
// would pass its secret vectors through memory that nothing wipes.

/// `$v` with its elements in the order given.
macro_rules! perm {
    ($v:expr; $a:literal, $b:literal, $c:literal, $d:literal) => {
        ::core::arch::x86_64::_mm256_permute4x64_epi64::<{ $a | ($b << 2) | ($c << 4) | ($d << 6) }>(
            $v,
        )
    };
}
pub(crate) use perm;

/// Limb `$i` of `$l - $r + 2p`, for carried `$r`.
macro_rules! sub {
    ($i:expr, $l:expr, $r:expr) => {{
        use ::core::arch::x86_64::{_mm256_add_epi64, _mm256_set1_epi64x, _mm256_sub_epi64};
        let bias = _mm256_set1_epi64x($crate::fe25519::avx2::Lanes::TWO_P[$i] as i64);
        _mm256_add_epi64($l, _mm256_sub_epi64(bias, $r))
    }};
}
pub(crate) use sub;

/// Limb `$i` of `$l + $r` in the elements whose bits in `$neg` are clear, and
/// of `$l - $r + 2p` in those where they are set. `$neg` has two bits per
/// element (`_mm256_blend_epi32`).
macro_rules! signed_sum {
    ($i:expr, $l:expr, $r:expr, $neg:literal) => {{
        use ::core::arch::x86_64::{_mm256_add_epi64, _mm256_blend_epi32};
        let (l, r) = ($l, $r);
        _mm256_blend_epi32::<$neg>(
            _mm256_add_epi64(l, r),
            $crate::fe25519::avx2::sub!($i, l, r),
        )
    }};
}
pub(crate) use signed_sum;

/// Sets limbs `2 $i` and `2 $i + 1` of the [`Lanes`] `$lanes` from limb `$i` of
/// four [`Fe`]s, below `2^52`.
macro_rules! set_radix51 {
    ($lanes:expr, $i:expr, $v:expr) => {{
        use ::core::arch::x86_64::{_mm256_and_si256, _mm256_set1_epi64x, _mm256_srli_epi64};
        let v = $v;
        let mask = _mm256_set1_epi64x($crate::fe25519::avx2::MASK26 as i64);
        $crate::x86_64::store_words(&mut $lanes.0[2 * $i], _mm256_and_si256(v, mask));
        $crate::x86_64::store_words(&mut $lanes.0[2 * $i + 1], _mm256_srli_epi64::<26>(v));
    }};
}
pub(crate) use set_radix51;

/// `ymm$acc += ymm$x * [$mem]`.
macro_rules! madd {
    ($acc:literal, $x:literal, $($mem:expr),+) => {
        concat!(
            "vpmuludq ymm12, ymm", $x, ", [", $($mem),+, "]\n",
            "vpaddq ymm", $acc, ", ymm", $acc, ", ymm12\n",
        )
    };
}

/// Row `$i` of the schoolbook product: limb `$i` of `a` times each limb `j` of
/// `b`, added to column `(i + j) % 10` (`ymm0` to `ymm9`). The columns are
/// listed by where the product's factor comes from: `b` or, for the columns
/// that wrap around, `19 b` in `s`; and by whether it is doubled, as it is for
/// two odd limbs, whose weights are both rounded up.
macro_rules! mul_row {
    ($i:literal; b: $($b:literal)*; b2: $($b2:literal)*; s: $($s:literal)*; s2: $($s2:literal)*) => {
        concat!(
            "vmovdqa ymm10, [{a} + 32*", $i, "]\n",
            "vpaddq ymm11, ymm10, ymm10\n",
            $(madd!($b, 10, "{b} + 32*(", $b, "-", $i, ")"),)*
            $(madd!($b2, 11, "{b} + 32*(", $b2, "-", $i, ")"),)*
            $(madd!($s, 10, "{s} + 32*(10+", $s, "-", $i, ")"),)*
            $(madd!($s2, 11, "{s} + 32*(10+", $s2, "-", $i, ")"),)*
        )
    };
}

/// Row `$i` of the square: limb `$i` of `a` times each limb `j >= i`, listed by
/// the factor's source as for [`mul_row`]: `a`; `s`, where the limbs from 5 are
/// multiplied by 19, or 38 if odd; or `d`, twice the odd limbs 3, 5 and 7, also
/// in `s`. `a2`, `d2` and `s2` double limb `$i`.
macro_rules! square_row {
    ($i:literal; a: $($a:literal)*; a2: $($a2:literal)*; d2: $($d2:literal)*; s: $($s:literal)*; s2: $($s2:literal)*) => {
        concat!(
            "vmovdqa ymm10, [{a} + 32*", $i, "]\n",
            "vpaddq ymm11, ymm10, ymm10\n",
            $(madd!($a, 10, "{a} + 32*(", $a, "-", $i, ")"),)*
            $(madd!($a2, 11, "{a} + 32*(", $a2, "-", $i, ")"),)*
            $(madd!($d2, 11, "{s} + 32*(", $d2, "-", $i, "-3)"),)*
            $(madd!($s, 10, "{s} + 32*(10+", $s, "-", $i, ")"),)*
            $(madd!($s2, 11, "{s} + 32*(10+", $s2, "-", $i, ")"),)*
        )
    };
}

/// Moves the part of column `$x` above `$bits` to column `$y`.
macro_rules! carry_step {
    ($x:literal, $bits:literal, $mask:literal, $y:literal) => {
        concat!(
            "vpsrlq ymm10, ymm",
            $x,
            ", ",
            $bits,
            "\n",
            "vpand ymm",
            $x,
            ", ymm",
            $x,
            ", ymm",
            $mask,
            "\n",
            "vpaddq ymm",
            $y,
            ", ymm",
            $y,
            ", ymm10\n",
        )
    };
}

/// Carries the columns `ymm0` to `ymm9`, below `2^64 - 2^40`, in two
/// interleaved chains, and stores them to `o`.
macro_rules! carry_and_store {
    () => {
        concat!(
            "vmovdqa ymm14, [{c} + 32]\n",
            "vmovdqa ymm15, [{c} + 64]\n",
            carry_step!(0, 26, 14, 1),
            carry_step!(5, 25, 15, 6),
            carry_step!(1, 25, 15, 2),
            carry_step!(6, 26, 14, 7),
            carry_step!(2, 26, 14, 3),
            carry_step!(7, 25, 15, 8),
            carry_step!(3, 25, 15, 4),
            carry_step!(8, 26, 14, 9),
            carry_step!(4, 26, 14, 5),
            // 2^255 = 19, and the carry can be above 2^32.
            "vpsrlq ymm10, ymm9, 25\n",
            "vpand ymm9, ymm9, ymm15\n",
            "vpsllq ymm11, ymm10, 4\n",
            "vpaddq ymm12, ymm10, ymm10\n",
            "vpaddq ymm11, ymm11, ymm10\n",
            "vpaddq ymm0, ymm0, ymm12\n",
            "vpaddq ymm0, ymm0, ymm11\n",
            carry_step!(5, 25, 15, 6),
            carry_step!(0, 26, 14, 1),
            "vmovdqa [{o}], ymm0\n",
            "vmovdqa [{o} + 32], ymm1\n",
            "vmovdqa [{o} + 64], ymm2\n",
            "vmovdqa [{o} + 96], ymm3\n",
            "vmovdqa [{o} + 128], ymm4\n",
            "vmovdqa [{o} + 160], ymm5\n",
            "vmovdqa [{o} + 192], ymm6\n",
            "vmovdqa [{o} + 224], ymm7\n",
            "vmovdqa [{o} + 256], ymm8\n",
            "vmovdqa [{o} + 288], ymm9\n",
        )
    };
}

/// `s[$j] = $src[$j] * ymm$by`.
macro_rules! scale {
    ($src:literal, $j:literal, $by:literal) => {
        concat!(
            "vpmuludq ymm12, ymm",
            $by,
            ", [",
            $src,
            " + 32*",
            $j,
            "]\n",
            "vmovdqa [{s} + 32*",
            $j,
            "], ymm12\n",
        )
    };
}

macro_rules! mul_block {
    ($o:ident, $a:ident, $b:ident, $s:ident; $($addend:expr, $d:ident)?) => {
        // SAFETY: the callers enable `avx2`. The block reads the ten vectors at
        // each of `a`, `b` (and `d`) and the four at `c`, and writes nine of
        // `s` before it reads them and all ten of `o`. All are 32-byte aligned
        // `Lanes` or `Constants` behind references that do not overlap where
        // written. It uses no stack and leaves the flags alone, and every
        // register it writes is an output.
        unsafe {
            asm!(
                "vmovdqa ymm13, [{c}]",
                scale!("{b}", 1, 13), scale!("{b}", 2, 13), scale!("{b}", 3, 13),
                scale!("{b}", 4, 13), scale!("{b}", 5, 13), scale!("{b}", 6, 13),
                scale!("{b}", 7, 13), scale!("{b}", 8, 13), scale!("{b}", 9, 13),
                "vmovdqa ymm10, [{a}]",
                "vpmuludq ymm0, ymm10, [{b}]",
                "vpmuludq ymm1, ymm10, [{b} + 32]",
                "vpmuludq ymm2, ymm10, [{b} + 64]",
                "vpmuludq ymm3, ymm10, [{b} + 96]",
                "vpmuludq ymm4, ymm10, [{b} + 128]",
                "vpmuludq ymm5, ymm10, [{b} + 160]",
                "vpmuludq ymm6, ymm10, [{b} + 192]",
                "vpmuludq ymm7, ymm10, [{b} + 224]",
                "vpmuludq ymm8, ymm10, [{b} + 256]",
                "vpmuludq ymm9, ymm10, [{b} + 288]",
                $($addend,)?
                mul_row!(1; b: 1 3 5 7 9; b2: 2 4 6 8; s: ; s2: 0),
                mul_row!(2; b: 2 3 4 5 6 7 8 9; b2: ; s: 0 1; s2: ),
                mul_row!(3; b: 3 5 7 9; b2: 4 6 8; s: 1; s2: 0 2),
                mul_row!(4; b: 4 5 6 7 8 9; b2: ; s: 0 1 2 3; s2: ),
                mul_row!(5; b: 5 7 9; b2: 6 8; s: 1 3; s2: 0 2 4),
                mul_row!(6; b: 6 7 8 9; b2: ; s: 0 1 2 3 4 5; s2: ),
                mul_row!(7; b: 7 9; b2: 8; s: 1 3 5; s2: 0 2 4 6),
                mul_row!(8; b: 8 9; b2: ; s: 0 1 2 3 4 5 6 7; s2: ),
                mul_row!(9; b: 9; b2: ; s: 1 3 5 7; s2: 0 2 4 6 8),
                carry_and_store!(),
                o = in(reg) $o,
                a = in(reg) $a,
                b = in(reg) $b,
                s = in(reg) $s,
                c = in(reg) &CONSTANTS,
                $(d = in(reg) $d,)?
                out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
                out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
                out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
                out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
                options(nostack, preserves_flags),
            );
        }
    };
}

/// `o = a * b`, using `s` as working storage. See the [bounds](self#bounds).
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) fn mul(o: &mut Lanes, a: &Lanes, b: &Lanes, s: &mut Lanes) {
    mul_block!(o, a, b, s;);
}

/// `o = a * b`, plus `4 * 121666 * d` in element 1, for carried `d`.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) fn mul_add(o: &mut Lanes, a: &Lanes, b: &Lanes, d: &Lanes, s: &mut Lanes) {
    mul_block!(o, a, b, s; concat!(
        "vmovdqa ymm13, [{c} + 96]\n",
        madd!(0, 13, "{d}"), madd!(1, 13, "{d} + 32"), madd!(2, 13, "{d} + 64"),
        madd!(3, 13, "{d} + 96"), madd!(4, 13, "{d} + 128"), madd!(5, 13, "{d} + 160"),
        madd!(6, 13, "{d} + 192"), madd!(7, 13, "{d} + 224"), madd!(8, 13, "{d} + 256"),
        madd!(9, 13, "{d} + 288"),
    ), d);
}

/// `o = a^2`, using `s` as working storage. See the [bounds](self#bounds).
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) fn square(o: &mut Lanes, a: &Lanes, s: &mut Lanes) {
    // SAFETY: as in `mul_block!`, with eight vectors of `s` written before they
    // are read.
    unsafe {
        asm!(
            "vmovdqa ymm13, [{c}]",
            "vpaddq ymm14, ymm13, ymm13",
            scale!("{a}", 5, 14), scale!("{a}", 6, 13), scale!("{a}", 7, 14),
            scale!("{a}", 8, 13), scale!("{a}", 9, 14),
            "vmovdqa ymm10, [{a} + 32*3]",
            "vmovdqa ymm11, [{a} + 32*5]",
            "vmovdqa ymm12, [{a} + 32*7]",
            "vpaddq ymm10, ymm10, ymm10",
            "vpaddq ymm11, ymm11, ymm11",
            "vpaddq ymm12, ymm12, ymm12",
            "vmovdqa [{s} + 32*(3-3)], ymm10",
            "vmovdqa [{s} + 32*(5-3)], ymm11",
            "vmovdqa [{s} + 32*(7-3)], ymm12",
            "vmovdqa ymm10, [{a}]",
            "vpaddq ymm11, ymm10, ymm10",
            "vpmuludq ymm0, ymm10, ymm10",
            "vpmuludq ymm1, ymm11, [{a} + 32]",
            "vpmuludq ymm2, ymm11, [{a} + 64]",
            "vpmuludq ymm3, ymm11, [{a} + 96]",
            "vpmuludq ymm4, ymm11, [{a} + 128]",
            "vpmuludq ymm5, ymm11, [{a} + 160]",
            "vpmuludq ymm6, ymm11, [{a} + 192]",
            "vpmuludq ymm7, ymm11, [{a} + 224]",
            "vpmuludq ymm8, ymm11, [{a} + 256]",
            "vpmuludq ymm9, ymm11, [{a} + 288]",
            square_row!(1; a: ; a2: 2 3 5 7 9; d2: 4 6 8; s: ; s2: 0),
            square_row!(2; a: 4; a2: 5 6 7 8 9; d2: ; s: 1; s2: 0),
            square_row!(3; a: ; a2: 6 7 9; d2: 8; s: ; s2: 0 1 2),
            square_row!(4; a: 8; a2: 9; d2: ; s: 1 3; s2: 0 2),
            square_row!(5; a: ; a2: ; d2: ; s: 0; s2: 1 2 3 4),
            square_row!(6; a: ; a2: ; d2: ; s: 2 3 5; s2: 4),
            square_row!(7; a: ; a2: ; d2: ; s: 4; s2: 5 6),
            square_row!(8; a: ; a2: ; d2: ; s: 6 7; s2: ),
            square_row!(9; a: ; a2: ; d2: ; s: 8; s2: ),
            carry_and_store!(),
            o = in(reg) o,
            a = in(reg) a,
            s = in(reg) s,
            c = in(reg) &CONSTANTS,
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
            out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
            out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;

    use super::super::tests::{encode, prime};
    use super::*;
    use crate::utils::test_util::XorShift64;
    use crate::x86_64::Avx2;

    /// `a * b`, `a * b + 4 * 121666 d` in element 1 and `a^2`.
    #[target_feature(enable = "avx2")]
    fn products_unchecked(a: &Lanes, b: &Lanes, d: &Lanes) -> [Lanes; 3] {
        let mut out = [Lanes::ZERO; 3];
        let mut scratch = Lanes::ZERO;
        mul(&mut out[0], a, b, &mut scratch);
        mul_add(&mut out[1], a, b, d, &mut scratch);
        square(&mut out[2], b, &mut scratch);
        out
    }

    fn value(lanes: &Lanes, j: usize) -> BigUint {
        (0..10).fold(BigUint::ZERO, |sum, i| {
            sum + (BigUint::from(lanes.0[i][j]) << (i * 51).div_ceil(2))
        })
    }

    /// The products equal the big-integer ones and are carried, for limbs at
    /// the bounds of the module documentation, zeros and random ones between.
    #[test]
    fn test_products_match_bigint() {
        let Some(_avx2) = Avx2::new() else {
            return;
        };
        let carried = |i: usize| (1u64 << (26 - i % 2)) + (1 << 18);
        let sum = |i: usize| (3u64 << (26 - i % 2)) + (1 << 18);
        for i in 0..10 {
            // Differences of carried elements are positive, and they and the
            // sums are within the bounds of a sum.
            let (max, two_p) = (carried(i) - 1, Lanes::TWO_P[i]);
            assert!(max <= two_p && two_p + max < sum(i) && 2 * max < sum(i));
        }
        let mut rng = XorShift64::new(0x3c6e_f372_fe94_f82b);
        for case in 0..2000 {
            let four = case % 2 == 1;
            let mut lanes = |bound: &dyn Fn(usize) -> u64, shape: usize| {
                Lanes(core::array::from_fn(|i| {
                    core::array::from_fn(|j| match (shape + j) % 8 {
                        0 => bound(i) - 1,
                        1 => 0,
                        2 if i == shape / 8 % 10 => bound(i) - 1,
                        2 => 0,
                        3 => u64::from(i == 0),
                        _ => rng.next_u64() % bound(i),
                    })
                }))
            };
            let (a, b) = if four {
                (lanes(&|i| 4 * sum(i), case / 2), lanes(&carried, case / 16))
            } else {
                (lanes(&sum, case / 2), lanes(&sum, case / 16))
            };
            let d = lanes(&carried, case / 3);
            // SAFETY: the token check above proves `avx2`.
            let [product, with_d, squared] = unsafe { products_unchecked(&a, &b, &d) };
            for j in 0..4 {
                let (va, vb) = (value(&a, j), value(&b, j));
                let addend = if j == 1 { 4 * 121666u32 } else { 0 } * value(&d, j);
                for (out, expected) in [
                    (&product, &va * &vb),
                    (&with_d, &va * &vb + addend),
                    (&squared, &vb * &vb),
                ] {
                    assert_eq!(out.get(j).to_bytes(), encode(&expected), "case {case}, {j}");
                    assert_eq!(value(out, j) % prime(), expected % prime());
                    for (i, limbs) in out.0.iter().enumerate() {
                        assert!(limbs[j] < carried(i), "case {case}, limb {i}");
                    }
                }
            }
        }
    }
}
