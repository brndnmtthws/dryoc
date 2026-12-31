//! Four field elements at a time on AVX-512IFMA's 256-bit registers, for public
//! values: the ladder of signature verification and pairs of square roots.
//!
//! Unlike the macros of [`super::ifma`], which the kernels for secrets expand
//! in place, these are functions. They may stay out of line and pass values
//! through memory, and nothing is wiped.

use core::arch::x86_64::*;

use super::{Fe, MASK51};
use crate::x86_64::{Avx512IfmaVl, load_words, store_words};

/// Four field elements, one per 64-bit lane, in five radix-2^51 limbs.
///
/// Limbs are *reduced* when below `2^51 + 2^15`: what [`mul`], [`square`] and
/// [`carry`] return. The products take limbs below `2^52`, which the
/// instructions read, so sums need a [`carry`] first.
#[derive(Clone, Copy)]
pub(crate) struct Lanes(pub(crate) [__m256i; 5]);

/// `2 p`, limb by limb.
pub(crate) const TWO_P: [i64; 5] = {
    let m = 2 * MASK51 as i64;
    [m - 36, m, m, m, m]
};

macro_rules! limbs {
    ($i:ident => $e:expr) => {{
        macro_rules! limb {
            ($n: literal) => {{
                let $i = $n;
                $e
            }};
        }
        $crate::fe25519::lanes_ifma::Lanes([limb!(0), limb!(1), limb!(2), limb!(3), limb!(4)])
    }};
}

/// Lanes `$a`, `$b`, `$c` and `$d` of a vector.
macro_rules! perm {
    ($v:expr; $a:literal, $b:literal, $c:literal, $d:literal) => {
        _mm256_permutex_epi64::<{ $a | ($b << 2) | ($c << 4) | ($d << 6) }>($v)
    };
}

#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
pub(crate) fn from_elements(elements: [&Fe; 4]) -> Lanes {
    let [a, b, c, d] = elements;
    limbs!(i => load_words(&[a.0[i], b.0[i], c.0[i], d.0[i]]))
}

/// The elements of the four lanes.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
pub(crate) fn to_elements(v: &Lanes) -> [Fe; 4] {
    let mut words = [[0u64; 4]; 5];
    for (words, limb) in words.iter_mut().zip(v.0) {
        store_words(words, limb);
    }
    core::array::from_fn(|lane| Fe(words.map(|limb| limb[lane])))
}

#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
fn times19(v: __m256i) -> __m256i {
    let v18 = _mm256_add_epi64(_mm256_slli_epi64::<4>(v), _mm256_slli_epi64::<1>(v));
    _mm256_add_epi64(v18, v)
}

/// Moves the bits of each limb from the 51st on to the next one. Reduces limbs
/// below `2^61`: they come out below `2^51 + 19 * 2^10`.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
pub(crate) fn carry(v: Lanes) -> Lanes {
    let [a, b, c, d, e] = v.0;
    let mask = _mm256_set1_epi64x(MASK51 as i64);
    let low = |x| _mm256_and_si256(x, mask);
    let high = |x| _mm256_srli_epi64::<51>(x);
    Lanes([
        _mm256_add_epi64(low(a), times19(high(e))),
        _mm256_add_epi64(low(b), high(a)),
        _mm256_add_epi64(low(c), high(b)),
        _mm256_add_epi64(low(d), high(c)),
        _mm256_add_epi64(low(e), high(d)),
    ])
}

/// Reduces a product given by its columns `sum(lo[i] 2^(51 i)) + sum(hi[i]
/// 2^(51 i + 52))`. Each `lo` and `hi` is below `5 * 2^52`, so a limb before
/// the carry is below `20 * 15 * 2^52 < 2^61`.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
fn reduce(lo: [__m256i; 9], hi: [__m256i; 9]) -> Lanes {
    let add = |x, y| _mm256_add_epi64(x, y);
    // A high half is one limb up, times 2.
    let double = |x| _mm256_add_epi64(x, x);
    carry(Lanes([
        add(lo[0], times19(add(lo[5], double(hi[4])))),
        add(
            add(lo[1], double(hi[0])),
            times19(add(lo[6], double(hi[5]))),
        ),
        add(
            add(lo[2], double(hi[1])),
            times19(add(lo[7], double(hi[6]))),
        ),
        add(
            add(lo[3], double(hi[2])),
            times19(add(lo[8], double(hi[7]))),
        ),
        add(add(lo[4], double(hi[3])), times19(double(hi[8]))),
    ]))
}

/// Lane-wise products of limbs below `2^52`.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
pub(crate) fn mul(a: &Lanes, b: &Lanes) -> Lanes {
    let (a, b) = (a.0, b.0);
    let zero = _mm256_setzero_si256();
    macro_rules! column {
        ($($i:literal * $j:literal),+) => {{
            let (mut lo, mut hi) = (zero, zero);
            $(
                lo = _mm256_madd52lo_epu64(lo, a[$i], b[$j]);
                hi = _mm256_madd52hi_epu64(hi, a[$i], b[$j]);
            )+
            (lo, hi)
        }};
    }
    let (l0, h0) = column!(0 * 0);
    let (l1, h1) = column!(0 * 1, 1 * 0);
    let (l2, h2) = column!(0 * 2, 1 * 1, 2 * 0);
    let (l3, h3) = column!(0 * 3, 1 * 2, 2 * 1, 3 * 0);
    let (l4, h4) = column!(0 * 4, 1 * 3, 2 * 2, 3 * 1, 4 * 0);
    let (l5, h5) = column!(1 * 4, 2 * 3, 3 * 2, 4 * 1);
    let (l6, h6) = column!(2 * 4, 3 * 3, 4 * 2);
    let (l7, h7) = column!(3 * 4, 4 * 3);
    let (l8, h8) = column!(4 * 4);
    reduce(
        [l0, l1, l2, l3, l4, l5, l6, l7, l8],
        [h0, h1, h2, h3, h4, h5, h6, h7, h8],
    )
}

/// [`mul`] of `a` with itself, forming the products of two different limbs
/// once.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
pub(crate) fn square(a: &Lanes) -> Lanes {
    let a = a.0;
    let zero = _mm256_setzero_si256();
    // Twice the sum of the first products, plus the square, if any. The limbs
    // cannot be doubled instead: the instructions ignore bit 52.
    macro_rules! column {
        ($($i:literal * $j:literal),*; $($k:literal)?) => {{
            let (mut lo, mut hi) = (zero, zero);
            $(
                lo = _mm256_madd52lo_epu64(lo, a[$i], a[$j]);
                hi = _mm256_madd52hi_epu64(hi, a[$i], a[$j]);
            )*
            lo = _mm256_add_epi64(lo, lo);
            hi = _mm256_add_epi64(hi, hi);
            $(
                lo = _mm256_madd52lo_epu64(lo, a[$k], a[$k]);
                hi = _mm256_madd52hi_epu64(hi, a[$k], a[$k]);
            )?
            (lo, hi)
        }};
    }
    let (l0, h0) = column!(; 0);
    let (l1, h1) = column!(0 * 1;);
    let (l2, h2) = column!(0 * 2; 1);
    let (l3, h3) = column!(0 * 3, 1 * 2;);
    let (l4, h4) = column!(0 * 4, 1 * 3; 2);
    let (l5, h5) = column!(1 * 4, 2 * 3;);
    let (l6, h6) = column!(2 * 4; 3);
    let (l7, h7) = column!(3 * 4;);
    let (l8, h8) = column!(; 4);
    reduce(
        [l0, l1, l2, l3, l4, l5, l6, l7, l8],
        [h0, h1, h2, h3, h4, h5, h6, h7, h8],
    )
}

/// `x + y`, or `x - y` in the lanes of the mask `NEGATE`, for a reduced `y`. A
/// difference has `2 p` added, which no limb of `y` exceeds.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
pub(crate) fn add_signed<const NEGATE: u8>(x: __m256i, y: __m256i, two_p: i64) -> __m256i {
    let bias = _mm256_set1_epi64x(two_p);
    _mm256_add_epi64(x, _mm256_mask_sub_epi64(y, NEGATE, bias, y))
}

/// `v^(2^k)`.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
fn pow2k(v: &Lanes, k: u32) -> Lanes {
    let mut r = *v;
    for _ in 0..k {
        r = square(&r);
    }
    r
}

/// [`super::pow_p58`] by the same chain.
#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
fn pow_p58_unchecked<const N: usize>(x: &[Fe; N]) -> [Fe; N] {
    const { assert!(N <= 4) }
    let x = from_elements(core::array::from_fn(|lane| {
        x.get(lane).unwrap_or(&Fe::ZERO)
    }));
    let t0 = square(&x); // 2
    let t2 = mul(&x, &pow2k(&t0, 2)); // 9
    let t3 = mul(&t0, &t2); // 11
    let t5 = mul(&t2, &square(&t3)); // 2^5 - 1
    let t6 = mul(&pow2k(&t5, 5), &t5); // 2^10 - 1
    let t7 = mul(&pow2k(&t6, 10), &t6); // 2^20 - 1
    let t8 = mul(&pow2k(&t7, 20), &t7); // 2^40 - 1
    let t9 = mul(&pow2k(&t8, 10), &t6); // 2^50 - 1
    let t10 = mul(&pow2k(&t9, 50), &t9); // 2^100 - 1
    let t11 = mul(&pow2k(&t10, 100), &t10); // 2^200 - 1
    let t19 = mul(&pow2k(&t11, 50), &t9); // 2^250 - 1
    let powers = to_elements(&mul(&pow2k(&t19, 2), &x)); // 2^252 - 3
    core::array::from_fn(|lane| powers[lane])
}

/// `x^((p - 5) / 8)` for up to four elements with limbs below `2^52`.
#[inline(always)]
pub(super) fn pow_p58<const N: usize>(_: Avx512IfmaVl, x: &[Fe; N]) -> [Fe; N] {
    // SAFETY: an `Avx512IfmaVl` token exists only after detection of
    // `avx512f`, `avx512vl` and `avx512ifma`, the features the kernel is
    // compiled for, together with the `avx2` that `avx512f` implies.
    unsafe { pow_p58_unchecked(x) }
}

pub(crate) use limbs;
pub(crate) use perm;

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;

    use super::*;
    use crate::utils::test_util::XorShift64;

    fn int(limbs: [u64; 5]) -> BigUint {
        limbs
            .iter()
            .rev()
            .fold(BigUint::ZERO, |acc, &limb| (acc << 51u32) + limb)
    }

    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn check_field_operations(operands: &[Fe]) {
        let p = (BigUint::from(1u8) << 255u32) - 19u8;
        let reduced = |fe: &Fe| fe.0.iter().all(|&l| l < (1 << 51) + (1 << 15));
        for i in 0..operands.len() {
            let get = |k: usize| &operands[(i + k) % operands.len()];
            let a = [get(0), get(1), get(2), get(3)];
            let b = [get(5), get(11), get(0), get(23)];
            let (va, vb) = (from_elements(a), from_elements(b));
            let (products, squares) = (to_elements(&mul(&va, &vb)), to_elements(&square(&va)));
            for lane in 0..4 {
                let (ia, ib) = (int(a[lane].0), int(b[lane].0));
                assert!(reduced(&products[lane]) && reduced(&squares[lane]));
                assert_eq!(int(products[lane].0) % &p, &ia * &ib % &p, "mul {i} {lane}");
                assert_eq!(
                    int(squares[lane].0) % &p,
                    &ia * &ia % &p,
                    "square {i} {lane}"
                );
            }
        }
        // Sums of the largest size that `carry` takes.
        for limbs in [[(1u64 << 61) - 1; 5], [1 << 60; 5], [MASK51 + 1; 5]] {
            let carried = to_elements(&carry(from_elements([&Fe(limbs); 4])));
            for lane in carried {
                assert!(reduced(&lane));
                assert_eq!(int(lane.0) % &p, int(limbs) % &p);
            }
        }
    }

    /// Products and squares agree with integers modulo `p`, up to the largest
    /// limbs the instructions read, and are reduced.
    #[test]
    fn test_field_operations_against_bigint() {
        if Avx512IfmaVl::new().is_none() {
            return;
        }
        let max = (1u64 << 52) - 1;
        let mut operands = vec![
            Fe::ZERO,
            Fe::ONE,
            Fe([max; 5]),
            Fe([max, 0, 0, 0, max]),
            Fe([0, max, 0, max, 0]),
            Fe([MASK51 - 18, MASK51, MASK51, MASK51, MASK51]),
            Fe([MASK51 - 19, MASK51, MASK51, MASK51, MASK51]),
        ];
        let mut rng = XorShift64::new(0x2ffd_72db_d01a_dfb7);
        for i in 0..2000 {
            let mask = if i % 2 == 0 { max } else { MASK51 };
            operands.push(Fe(core::array::from_fn(|_| rng.next_u64() & mask)));
        }
        // SAFETY: the token above proves the features.
        unsafe { check_field_operations(&operands) }
    }

    /// Every lane holds the power that the scalar chain computes.
    #[test]
    fn test_pow_p58_matches_scalar() {
        let Some(ifma) = Avx512IfmaVl::new() else {
            return;
        };
        let mut rng = XorShift64::new(0xba7c_9045_f12c_7f99);
        let mut x = [
            Fe::ZERO,
            Fe::ONE,
            Fe([MASK51 + (1 << 13); 5]),
            Fe::ONE.neg(),
        ];
        for _ in 0..50 {
            let expected = x.map(|fe| super::super::pow_p58(&fe).to_bytes());
            assert_eq!(pow_p58(ifma, &x).map(Fe::to_bytes), expected);
            let [a, b, ..] = x;
            assert_eq!(pow_p58(ifma, &[a, b]).map(Fe::to_bytes), expected[..2]);
            x = core::array::from_fn(|_| Fe::from_bytes(&rng.next_bytes32()));
        }
    }
}
