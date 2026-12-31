//! The ladder of [`super::verify_equation_vartime`] on AVX-512IFMA.
//!
//! One 256-bit register holds one limb of all four coordinates `(X, Y, Z, T)`,
//! so that each doubling and each addition is two vector products: one of the
//! coordinates and one of the factors `E`, `F`, `G`, `H` (Hisil, Wong, Carter
//! and Dawson, "Twisted Edwards Curves Revisited", section 4). The doublings,
//! additions, scalars and tables are those of the scalar ladder.
//!
//! Everything here is public, so branches and table indices depend on the
//! values, and nothing is wiped.

use core::arch::x86_64::*;

use super::{EDWARDS_D2, Naf, Niels, Point, TABLES, VerifySum};
use crate::fe25519::Fe;
use crate::fe25519::lanes_ifma::{
    Lanes, TWO_P, add_signed, carry, from_elements, limbs, mul, perm, square, to_elements,
};
use crate::x86_64::Avx512IfmaVl;

/// A point in extended coordinates `(X, Y, Z, T)`, reduced.
///
/// The operations update it in place: a point returned by value is copied with
/// 64-byte loads, which must wait until the 32-byte stores before them have
/// left the store buffer. That took longer than the arithmetic.
#[derive(Clone, Copy)]
struct Extended(Lanes);

/// A point cached for additions: `(Y + X, Y - X, 2 Z, 2 d T)`, with limbs below
/// `2^52`.
#[derive(Clone, Copy)]
struct Cached(Lanes);

impl Extended {
    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn new(p: &Point) -> Extended {
        // The limbs of a negated coordinate may reach `2^52`.
        Extended(carry(from_elements([&p.x, &p.y, &p.z, &p.t])))
    }

    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn double(&mut self) {
        let p = self.0.0;
        // (X, Y, Z, X + Y)
        let coordinates = carry(limbs!(i => _mm256_add_epi64(
            perm!(p[i]; 0, 1, 2, 0),
            _mm256_maskz_permutex_epi64::<0b01_00_00_00>(0b1000, p[i]),
        )));
        // (A, B, Z^2, S)
        let s = square(&coordinates).0;
        // E = A + B - S, F = A - B + 2 Z^2, G = A - B, H = A + B, below 2^54.
        let efgh = carry(limbs!(i => {
            let ab = add_signed::<0b0110>(perm!(s[i]; 0, 0, 0, 0), perm!(s[i]; 1, 1, 1, 1), TWO_P[i]);
            // (S, Z^2, 0, 0)
            let other = _mm256_maskz_permutex_epi64::<0b00_00_10_11>(0b0011, s[i]);
            let sum = add_signed::<0b0001>(ab, other, TWO_P[i]);
            _mm256_mask_add_epi64(sum, 0b0010, sum, other)
        }))
        .0;
        self.0 = mul(
            &limbs!(i => perm!(efgh[i]; 0, 2, 1, 0)),
            &limbs!(i => perm!(efgh[i]; 1, 3, 2, 3)),
        );
    }

    /// (Y + X, Y - X, Z, T)
    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn sum_and_difference(&self) -> Lanes {
        let p = self.0.0;
        carry(limbs!(i => add_signed::<0b0010>(
            perm!(p[i]; 1, 1, 2, 3),
            _mm256_maskz_permutex_epi64::<0>(0b0011, p[i]),
            TWO_P[i],
        )))
    }

    /// Adds `n`, or subtracts it if `negate`.
    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn add(&mut self, n: &Cached, negate: bool) {
        let n = if negate { n.neg() } else { *n };
        // (PP, MM, ZZ, TT)
        let s = mul(&self.sum_and_difference(), &n.0).0;
        // E = PP - MM, H = PP + MM, F = ZZ - TT, G = ZZ + TT
        let ehfg = carry(limbs!(i => add_signed::<0b0101>(
            perm!(s[i]; 0, 0, 2, 2),
            perm!(s[i]; 1, 1, 3, 3),
            TWO_P[i],
        )))
        .0;
        self.0 = mul(
            &limbs!(i => perm!(ehfg[i]; 0, 1, 2, 0)),
            &limbs!(i => perm!(ehfg[i]; 2, 3, 3, 1)),
        );
    }

    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn to_cached(self) -> Cached {
        const TWO: Fe = Fe([2, 0, 0, 0, 0]);
        let scale = from_elements([&Fe::ONE, &Fe::ONE, &TWO, &EDWARDS_D2]);
        Cached(mul(&self.sum_and_difference(), &scale))
    }

    /// The odd multiples `self, 3 self, ..., 15 self`.
    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn odd_multiples(mut self) -> [Cached; 8] {
        let mut odd = [self.to_cached(); 8];
        let mut double = self;
        double.double();
        let double = double.to_cached();
        for entry in odd.iter_mut().skip(1) {
            self.add(&double, false);
            *entry = self.to_cached();
        }
        odd
    }

    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn is_identity(&self) -> bool {
        let [x, y, z, _] = to_elements(&self.0);
        x.equal(&Fe::ZERO) & y.equal(&z) != 0
    }
}

impl Cached {
    /// The table entry `n`, whose `Z` is 1.
    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn from_niels(n: &Niels) -> Cached {
        const TWO: Fe = Fe([2, 0, 0, 0, 0]);
        Cached(from_elements([&n.y_plus_x, &n.y_minus_x, &TWO, &n.xy2d]))
    }

    /// The negative point: the sums swapped and `2 d T` negated.
    #[inline]
    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn neg(&self) -> Cached {
        let zero = _mm256_setzero_si256();
        let n = self.0.0;
        // `2 p` minus a reduced limb is below `2^52`.
        Cached(limbs!(i => add_signed::<0b1000>(zero, perm!(n[i]; 1, 0, 2, 3), TWO_P[i])))
    }
}

#[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
fn is_identity_unchecked(sum: &VerifySum) -> bool {
    let odd_a = Extended::new(&sum.a).odd_multiples();
    let odd_r = Extended::new(&sum.r).odd_multiples();
    let a = Naf::new::<5>(&sum.a_scalar);
    let r = Naf::new::<5>(&sum.r_scalar);
    let b = Naf::new::<8>(&sum.b_scalar);
    let b_high = Naf::new::<8>(&sum.b_high_scalar);

    let len = a.len.max(r.len).max(b.len).max(b_high.len);
    let mut p = Extended::new(&Point::IDENTITY);
    for i in (0..len).rev() {
        p.double();
        for (odd, digit) in [(&odd_a, a.digits[i]), (&odd_r, r.digits[i])] {
            if digit != 0 {
                p.add(&odd[usize::from(digit.unsigned_abs()) / 2], digit < 0);
            }
        }
        for (odd, digit) in [
            (&TABLES.odd, b.digits[i]),
            (&TABLES.odd_high, b_high.digits[i]),
        ] {
            if digit != 0 {
                let entry = &odd[usize::from(digit.unsigned_abs()) / 2];
                p.add(&Cached::from_niels(entry), digit < 0);
            }
        }
    }
    p.is_identity()
}

/// Whether `sum` is the neutral element.
#[inline(always)]
pub(super) fn is_identity(_: Avx512IfmaVl, sum: &VerifySum) -> bool {
    // SAFETY: an `Avx512IfmaVl` token exists only after detection of
    // `avx512f`, `avx512vl` and `avx512ifma`, the features the kernel is
    // compiled for, together with the `avx2` that `avx512f` implies.
    unsafe { is_identity_unchecked(sum) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::XorShift64;

    #[target_feature(enable = "avx512f,avx512vl,avx512ifma")]
    fn check_points(p: &Point, q: &Point) {
        let encode = |v: Extended| {
            let [x, y, z, t] = to_elements(&v.0);
            assert_eq!(x.mul(&y).to_bytes(), z.mul(&t).to_bytes());
            Point { x, y, z, t }.compress()
        };
        let add = |mut p: Extended, n: &Cached, negate| {
            p.add(n, negate);
            p
        };
        let (vp, vq) = (Extended::new(p), Extended::new(q));
        assert_eq!(encode(vp), p.compress());
        let mut double = vp;
        double.double();
        assert_eq!(encode(double), p.double().compress());
        let cached = q.to_projective_niels();
        let n = vq.to_cached();
        assert_eq!(
            encode(add(vp, &n, false)),
            p.add_projective_niels(&cached).compress()
        );
        assert_eq!(
            encode(add(vp, &n, true)),
            p.add_projective_niels(&cached.neg()).compress()
        );
        for (entry, scalar) in vp.odd_multiples().iter().zip(p.odd_multiples_niels()) {
            assert_eq!(
                encode(add(vq, entry, false)),
                q.add_projective_niels(&scalar).compress()
            );
        }
        assert!(add(vp, &vp.to_cached(), true).is_identity());
        assert_eq!(vp.is_identity(), p.is_identity());
        for entry in TABLES.odd.iter().chain(&TABLES.odd_high) {
            assert_eq!(
                encode(add(vp, &Cached::from_niels(entry), false)),
                p.add_niels(entry).compress()
            );
        }
    }

    /// Doublings, additions and the tables agree with the scalar code, for
    /// points of all orders.
    #[test]
    fn test_points_match_scalar() {
        use curve25519_dalek::constants::{ED25519_BASEPOINT_TABLE, EIGHT_TORSION};
        use curve25519_dalek::scalar::Scalar;

        if Avx512IfmaVl::new().is_none() {
            return;
        }
        let mut points = Vec::new();
        for (i, torsion) in EIGHT_TORSION.iter().enumerate() {
            let multiple = ED25519_BASEPOINT_TABLE * &Scalar::from(i as u64 + 0x1234_5678_9abc);
            for point in [*torsion, multiple + torsion] {
                let point = Point::decompress(&point.compress().to_bytes()).unwrap();
                points.extend([point, point.neg(), point.double()]);
            }
        }
        for (i, p) in points.iter().enumerate() {
            // SAFETY: the token above proves the features.
            unsafe { check_points(p, &points[(i * 7 + 5) % points.len()]) }
        }
    }

    /// The kernel and the scalar ladder decide the same for true and false
    /// equations.
    #[test]
    fn test_ladder_matches_scalar() {
        let Some(ifma) = Avx512IfmaVl::new() else {
            return;
        };
        let mut rng = XorShift64::new(0xb8e1_afed_6a26_7e96);
        let mut identities = 0;
        for i in 0..400 {
            let mut scalar = || {
                let mut s = rng.next_bytes32();
                s[31] &= 0x0f;
                s
            };
            let (a, r) = (scalar(), scalar());
            let mut half = scalar();
            half[16..].fill(0);
            let mut sum = VerifySum {
                a: super::super::mul_base(&a),
                r: super::super::mul_base(&r),
                a_scalar: half,
                r_scalar: scalar(),
                b_scalar: [0; 32],
                b_high_scalar: [0; 32],
            };
            // Minus the first two terms, so that the sum is the identity.
            let mut b = [0; 32];
            super::super::scalar::mul_add(&mut b, &sum.r_scalar, &r, &[0; 32]);
            let partial = b;
            super::super::scalar::mul_add(&mut b, &sum.a_scalar, &a, &partial);
            let mut minus_one = super::super::scalar::L;
            minus_one[0] -= 1;
            let mut minus_one_bytes = [0; 32];
            super::super::scalar::store(&mut minus_one_bytes, minus_one);
            let positive = b;
            super::super::scalar::mul_add(&mut b, &positive, &minus_one_bytes, &[0; 32]);
            if i % 4 == 3 {
                b[i / 4 % 31] ^= 1;
            }
            sum.b_scalar[..16].copy_from_slice(&b[..16]);
            sum.b_high_scalar[..16].copy_from_slice(&b[16..]);
            let expected = sum.is_identity_vartime_impl();
            assert_eq!(expected, i % 4 != 3, "{i}");
            assert_eq!(is_identity(ifma, &sum), expected, "{i}");
            identities += usize::from(expected);
        }
        assert_eq!(identities, 300);
    }
}
