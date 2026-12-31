//! Group arithmetic on edwards25519 for Ed25519 and `crypto_core`.
//!
//! Points use extended twisted Edwards coordinates over
//! [`crate::fe25519::Fe`]; the formulas are generic over a [`Field`], and
//! both scalar multiplications run on the four-limb `Fe64` on AArch64.
//! Two scalar multiplications are provided:
//!
//! - [`mul_base`]: `[s]B` for a *secret* scalar `s`, through a precomputed
//!   table of basepoint multiples in affine Niels form (the layout of
//!   libsodium's `ge25519_scalarmult_base` and dalek's basepoint table). The
//!   scalar is consumed as 64 signed radix-16 digits; every digit selects a
//!   table entry with constant-time compares and conditional moves, so the
//!   sequence of operations and memory accesses does not depend on the scalar.
//! - [`Point::double_scalar_mul_basepoint_vartime`]: `[a]A + [b]B` for *public*
//!   scalars (signature verification) by Straus's method over width-5 / width-8
//!   non-adjacent forms, with branches on the digits.
//!
//! [`Point::is_torsion_free`] checks subgroup membership without one.
//! [`scalar`] is the arithmetic modulo the basepoint order.
//!
//! Both tables are precomputed constants in [`tables`].

use subtle::ConditionallySelectable;
use zeroize::Zeroize;

#[cfg(all(target_arch = "aarch64", not(miri)))]
use crate::fe25519::Fe64;
use crate::fe25519::{EDWARDS_D, Fe, SQRT_M1};

#[cfg(dryoc_edwards_neon)]
mod edwards25519_neon;
#[cfg(target_arch = "x86_64")]
mod edwards25519_x86_64;
#[cfg(all(target_arch = "x86_64", not(miri)))]
mod fixed_base_ifma;
pub(crate) mod scalar;
mod tables;

use tables::TABLES;

/// `2 * d`, where `d = -121665 / 121666` is the curve constant.
const EDWARDS_D2: Fe = Fe([
    0x0006_9b94_26b2_f159,
    0x0003_5050_762a_dd7a,
    0x0003_cf44_c003_8052,
    0x0006_738c_c740_7977,
    0x0002_406d_9dc5_6dff,
]);

/// `a - d = -(d + 1)`, for the curve's `a = -1`; see
/// [`Point::is_torsion_free`].
const EDWARDS_A_MINUS_D: Fe = {
    let [d0, d1, d2, d3, d4] = EDWARDS_D.0;
    Fe([d0 + 1, d1, d2, d3, d4]).canonical_neg()
};

/// `2 (a + d) = 2 d - 2`; see [`Point::is_torsion_free`].
const EDWARDS_2A_PLUS_2D: Fe = {
    let [d0, d1, d2, d3, d4] = EDWARDS_D2.0;
    Fe([d0 - 2, d1, d2, d3, d4])
};

/// `sqrt(-32 d)`; see [`Point::is_torsion_free`].
const SQRT_M32D: Fe = Fe([
    0x0007_3ec8_97eb_404c,
    0x0005_dfcb_1c81_2353,
    0x0002_192e_3772_f923,
    0x0003_6ff6_67d3_f230,
    0x0001_84e3_75b9_80a7,
]);

/// The field arithmetic of the point formulas: [`Fe`], or on AArch64 the
/// four-limb [`Fe64`], whose products take about a quarter fewer multiplies
/// (the basepoint and double-scalar multiplications are bound by the
/// multipliers there). Radix 2^51 needs its documented limb bounds on
/// multiply inputs and reduced subtrahends, which the formulas keep; four
/// limbs take any value below `2^256`.
pub(crate) trait Field: Copy {
    const ZERO: Self;
    const ONE: Self;
    fn add(&self, b: &Self) -> Self;
    fn sub(&self, b: &Self) -> Self;
    fn mul(&self, b: &Self) -> Self;
    fn square(&self) -> Self;
    /// `-self` for a reduced `self`.
    fn neg(&self) -> Self;
    /// `b` when `mask` is all ones and `self` when it is zero, with the same
    /// operations either way.
    fn select(&self, b: &Self, mask: u64) -> Self;
    /// The element given in radix 2^51 with limbs below `2^51` (the
    /// canonical table entries and constants).
    fn from_reduced(f: &Fe) -> Self;
    /// The element given by a public radix-2^51 value.
    fn from_public(f: &Fe) -> Self;
    /// The element in radix 2^51, weakly reduced like a multiply output.
    fn to_fe(self) -> Fe;
}

impl Field for Fe {
    const ONE: Fe = Fe::ONE;
    const ZERO: Fe = Fe::ZERO;

    #[inline(always)]
    fn add(&self, b: &Fe) -> Fe {
        Fe::add(self, b)
    }

    #[inline(always)]
    fn sub(&self, b: &Fe) -> Fe {
        Fe::sub(self, b)
    }

    #[inline(always)]
    fn mul(&self, b: &Fe) -> Fe {
        Fe::mul(self, b)
    }

    #[inline(always)]
    fn square(&self) -> Fe {
        Fe::square(self)
    }

    #[inline(always)]
    fn neg(&self) -> Fe {
        Fe::neg(self)
    }

    #[inline(always)]
    fn select(&self, b: &Fe, mask: u64) -> Fe {
        let mut out = *self;
        out.conditional_assign(b, mask);
        out
    }

    #[inline(always)]
    fn from_reduced(f: &Fe) -> Fe {
        *f
    }

    #[inline(always)]
    fn from_public(f: &Fe) -> Fe {
        *f
    }

    #[inline(always)]
    fn to_fe(self) -> Fe {
        self
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
impl Field for Fe64 {
    const ONE: Fe64 = Fe64::ONE;
    const ZERO: Fe64 = Fe64::ZERO;

    #[inline(always)]
    fn add(&self, b: &Fe64) -> Fe64 {
        Fe64::add(self, b)
    }

    #[inline(always)]
    fn sub(&self, b: &Fe64) -> Fe64 {
        Fe64::sub(self, b)
    }

    #[inline(always)]
    fn mul(&self, b: &Fe64) -> Fe64 {
        Fe64::mul(self, b)
    }

    #[inline(always)]
    fn square(&self) -> Fe64 {
        Fe64::square(self)
    }

    #[inline(always)]
    fn neg(&self) -> Fe64 {
        Fe64::ZERO.sub(self)
    }

    #[inline(always)]
    fn select(&self, b: &Fe64, mask: u64) -> Fe64 {
        Fe64::select(self, b, mask)
    }

    #[inline(always)]
    fn from_reduced(f: &Fe) -> Fe64 {
        Fe64::from_fe(f)
    }

    fn from_public(f: &Fe) -> Fe64 {
        Fe64::from_bytes(&f.to_bytes())
    }

    #[inline(always)]
    fn to_fe(self) -> Fe {
        Fe64::to_fe(self)
    }
}

/// The field of [`mul_base`] and
/// [`Point::double_scalar_mul_basepoint_vartime`].
#[cfg(all(target_arch = "aarch64", not(miri)))]
type ScalarMulField = Fe64;
/// The field of [`mul_base`] and
/// [`Point::double_scalar_mul_basepoint_vartime`].
#[cfg(not(all(target_arch = "aarch64", not(miri))))]
type ScalarMulField = Fe;

/// Point in extended coordinates: `x = X / Z`, `y = Y / Z`, `x * y = T / Z`.
///
/// Coordinates are always weakly reduced multiply outputs.
#[derive(Clone, Copy, Zeroize)]
pub(crate) struct Point<F = Fe> {
    x: F,
    y: F,
    z: F,
    t: F,
}

/// Affine point cached for mixed addition: `(y + x, y - x, 2 d x y)`, each
/// canonically reduced in the tables.
#[derive(Clone, Copy, Zeroize)]
struct Niels<F = Fe> {
    y_plus_x: F,
    y_minus_x: F,
    xy2d: F,
}

/// Point in projective coordinates `(X : Y : Z)`, an extended point with its
/// `T` dropped. Used between consecutive doublings in the variable-time
/// double-scalar multiplication, where `T` is only needed by an addition.
#[derive(Clone, Copy)]
struct Projective<F = Fe> {
    x: F,
    y: F,
    z: F,
}

/// Extended point cached for repeated variable-base mixed addition:
/// `(Y + X, Y - X, 2 Z, 2 d T)` (dalek's `ProjectiveNielsPoint` with `Z`
/// pre-doubled). In radix 2^51 the sums are add/sub outputs (below 2^53),
/// `t2d` a weakly reduced multiply output (below 2^51 + 2^13); every field
/// is a valid `mul` operand (below 2^54) but not canonical.
#[derive(Clone, Copy)]
struct ProjectiveNiels<F = Fe> {
    y_plus_x: F,
    y_minus_x: F,
    z2: F,
    t2d: F,
}

impl<F: Field> ProjectiveNiels<F> {
    /// `-self`: swap the sums and negate `2 d T`.
    ///
    /// Only used by the variable-time verification ladder on public points,
    /// so it may stay out of line.
    fn neg(&self) -> ProjectiveNiels<F> {
        ProjectiveNiels {
            y_plus_x: self.y_minus_x,
            y_minus_x: self.y_plus_x,
            z2: self.z2,
            t2d: self.t2d.neg(),
        }
    }
}

impl<F: Field> Projective<F> {
    const IDENTITY: Projective<F> = Projective {
        x: F::ZERO,
        y: F::ONE,
        z: F::ONE,
    };

    /// `E, F, G, H` of dbl-2008-hwcd with `a = -1`, all negated (the same
    /// projective point): `X3 = E F`, `Y3 = G H`, `Z3 = F G`, `T3 = E H`.
    /// Subtrahends are reduced squares and every multiply input is below
    /// 2^54 per limb.
    #[inline(always)]
    fn double_parts(&self) -> (F, F, F, F) {
        let a = self.x.square();
        let b = self.y.square();
        let zz = self.z.square();
        let c = zz.add(&zz);
        let s = self.x.add(&self.y).square();
        let h = a.add(&b);
        let e = h.sub(&s);
        let g = a.sub(&b);
        let f = c.add(&g);
        (e, f, g, h)
    }

    /// `2 * self` without `T` (3M + 4S).
    #[inline(always)]
    fn double(&self) -> Projective<F> {
        let (e, f, g, h) = self.double_parts();
        Projective {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
        }
    }

    /// `2 * self` in extended coordinates (4M + 4S).
    #[inline(always)]
    fn double_extended(&self) -> Point<F> {
        let (e, f, g, h) = self.double_parts();
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }
}

impl ConditionallySelectable for Niels {
    /// `#[inline(always)]`: [`select_row_scalar`] folds the secret-selected
    /// entry through it, and at opt-level `z` and `s` LLVM kept it out of
    /// line, returning each accumulated copy through a stack slot of the
    /// lookup's frame that nothing wipes.
    #[inline(always)]
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        let mask = 0u64.wrapping_sub(u64::from(choice.unwrap_u8()));
        let mut out = *a;
        out.y_plus_x.conditional_assign(&b.y_plus_x, mask);
        out.y_minus_x.conditional_assign(&b.y_minus_x, mask);
        out.xy2d.conditional_assign(&b.xy2d, mask);
        out
    }
}

impl Niels {
    const IDENTITY: Niels = Niels {
        y_plus_x: Fe::ONE,
        y_minus_x: Fe::ONE,
        xy2d: Fe::ZERO,
    };
}

#[cfg(all(dryoc_edwards_neon, not(miri)))]
impl Niels<Fe64> {
    /// The difference and sum of (y+x)/2 and (y-x)/2 are affine x and y.
    #[inline(always)]
    fn to_point(self) -> Point<Fe64> {
        let u = self.y_plus_x.sub(&self.y_minus_x);
        let v = self.y_plus_x.add(&self.y_minus_x);
        Point {
            x: u,
            y: v,
            z: Fe64::ONE,
            t: u.mul(&v),
        }
    }

    /// Apply a digit's sign to a `BASE64` entry (or the identity). For
    /// negative digits `!(t + 37) = 2p - t`. Construction of that table
    /// checks that adding 37 cannot carry out of limb zero; the identity
    /// has `t = 0`. Positive digits leave every limb unchanged.
    #[inline(always)]
    fn conditional_negate(self, mask: u64) -> Self {
        let [a, b, c, d] = self.xy2d.0;
        let a = a.wrapping_add(37 & mask);
        Self {
            y_plus_x: self.y_plus_x.select(&self.y_minus_x, mask),
            y_minus_x: self.y_minus_x.select(&self.y_plus_x, mask),
            xy2d: Fe64([a ^ mask, b ^ mask, c ^ mask, d ^ mask]),
        }
    }
}

impl<F: Field> Niels<F> {
    /// The canonical table entry `n` in the field `F`, negated when `mask`
    /// is all ones: the sums swapped and `2 d x y` negated.
    ///
    /// `#[inline(always)]`: [`select`] applies it to the secret-selected
    /// entry, and at opt-level `z` and `s` LLVM kept the negation out of
    /// line, taking the entry (which stays in registers with NEON) and the
    /// negated copy through memory.
    #[inline(always)]
    fn from_table(n: &Niels, mask: u64) -> Niels<F> {
        let p = F::from_reduced(&n.y_plus_x);
        let m = F::from_reduced(&n.y_minus_x);
        let t = F::from_reduced(&n.xy2d);
        Niels {
            y_plus_x: p.select(&m, mask),
            y_minus_x: m.select(&p, mask),
            xy2d: t.select(&t.neg(), mask),
        }
    }
}

impl<F: Field> Point<F> {
    const IDENTITY: Point<F> = Point {
        x: F::ZERO,
        y: F::ONE,
        z: F::ONE,
        t: F::ZERO,
    };

    /// The public point `p` in the field `F`.
    fn from_public(p: &Point) -> Point<F> {
        Point {
            x: F::from_public(&p.x),
            y: F::from_public(&p.y),
            z: F::from_public(&p.z),
            t: F::from_public(&p.t),
        }
    }

    /// The same point in radix 2^51 (weakly reduced).
    #[inline(always)]
    fn to_fe(self) -> Point {
        Point {
            x: self.x.to_fe(),
            y: self.y.to_fe(),
            z: self.z.to_fe(),
            t: self.t.to_fe(),
        }
    }

    /// `self + n` (add-2008-hwcd-3 with the cached Niels operand). Every
    /// subtrahend is reduced and every multiply input is below 2^54 per limb.
    #[inline(always)]
    fn add_niels(&self, n: &Niels<F>) -> Point<F> {
        self.add_niels_scaled::<false>(n)
    }

    /// Halving the cached affine coordinates halves all four intermediates
    /// when `zz` is Z rather than 2Z. Every output then scales by 1/4.
    #[inline(always)]
    fn add_niels_scaled<const HALF: bool>(&self, n: &Niels<F>) -> Point<F> {
        let pp = self.y.add(&self.x).mul(&n.y_plus_x);
        let mm = self.y.sub(&self.x).mul(&n.y_minus_x);
        let tt = self.t.mul(&n.xy2d);
        let zz = if HALF { self.z } else { self.z.add(&self.z) };
        let e = pp.sub(&mm);
        let h = pp.add(&mm);
        let f = zz.sub(&tt);
        let g = zz.add(&tt);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    /// `self + n` for a cached extended operand (add-2008-hwcd-3, 8M): the
    /// `2 d T` and `2 Z` of the operand are precomputed. Subtrahends are
    /// reduced multiply outputs and every multiply input is below 2^54.
    #[inline(always)]
    fn add_projective_niels(&self, n: &ProjectiveNiels<F>) -> Point<F> {
        let pp = self.y.add(&self.x).mul(&n.y_plus_x);
        let mm = self.y.sub(&self.x).mul(&n.y_minus_x);
        let tt = self.t.mul(&n.t2d);
        let zz = self.z.mul(&n.z2);
        let e = pp.sub(&mm);
        let h = pp.add(&mm);
        let f = zz.sub(&tt);
        let g = zz.add(&tt);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    /// `2 * self` (dbl-2008-hwcd with `a = -1`, 4M + 4S).
    #[inline(always)]
    fn double(&self) -> Point<F> {
        self.to_projective().double_extended()
    }

    /// Drops `T`.
    #[inline(always)]
    fn to_projective(self) -> Projective<F> {
        Projective {
            x: self.x,
            y: self.y,
            z: self.z,
        }
    }

    /// Cached form for repeated mixed additions of this point.
    #[inline(always)]
    fn to_projective_niels(self) -> ProjectiveNiels<F> {
        ProjectiveNiels {
            y_plus_x: self.y.add(&self.x),
            y_minus_x: self.y.sub(&self.x),
            z2: self.z.add(&self.z),
            t2d: self.t.mul(&F::from_reduced(&EDWARDS_D2)),
        }
    }

    /// Odd multiples `self, 3 self, ..., 15 self`, cached for mixed addition.
    ///
    /// Not `#[inline(always)]` in unoptimized builds: always-inlining these
    /// point operations into the caller merges them into one wasm function
    /// with more than the 50,000 locals that wasm engines allow. In a debug
    /// build (`debug_assertions`) this is a real call boundary; release
    /// builds force the inline as before.
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn odd_multiples_niels(self) -> [ProjectiveNiels<F>; 8] {
        let double = self.double().to_projective_niels();
        let mut odd = [self.to_projective_niels(); 8];
        let mut multiple = self;
        for entry in odd.iter_mut().skip(1) {
            multiple = multiple.add_projective_niels(&double);
            *entry = multiple.to_projective_niels();
        }
        odd
    }

    /// `p + da * A + db * B` for NAF digits `da`, `db` (odd or zero) and the
    /// odd multiples `odd[j] = (2 j + 1) A`.
    ///
    /// Not `#[inline(always)]` in unoptimized builds, like
    /// [`Point::odd_multiples_niels`]: the debug build must not merge its
    /// point operations into the ladder function (wasm caps functions at
    /// 50,000 locals). Release builds force the inline so the BMI2 copy of
    /// the ladder keeps `mulx` codegen for these additions.
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn add_digits(mut p: Point<F>, odd: &[ProjectiveNiels<F>; 8], da: i8, db: i8) -> Point<F> {
        if da > 0 {
            p = p.add_projective_niels(&odd[da as usize / 2]);
        } else if da < 0 {
            p = p.add_projective_niels(&odd[(-da) as usize / 2].neg());
        }
        if db != 0 {
            let n = &TABLES.odd[db.unsigned_abs() as usize / 2];
            let negate = if db < 0 { u64::MAX } else { 0 };
            p = p.add_niels(&Niels::from_table(n, negate));
        }
        p
    }

    /// `[a]A + [b]B` for the point `A` in the field `F`, as
    /// [`Point::double_scalar_mul_basepoint_vartime`] describes.
    #[inline(always)]
    fn double_scalar_mul_basepoint_vartime_in(
        a_point: &Point,
        a: &[u8; 32],
        b: &[u8; 32],
    ) -> Point {
        let a_naf = naf::<5>(a);
        let b_naf = naf::<8>(b);

        let odd = Point::<F>::from_public(a_point).odd_multiples_niels();
        let top = (0..256).rev().find(|&i| a_naf[i] != 0 || b_naf[i] != 0);
        let Some(top) = top else {
            return Point::IDENTITY;
        };
        let mut r = Projective::<F>::IDENTITY;
        for i in (1..=top).rev() {
            let da = a_naf[i];
            let db = b_naf[i];
            if da == 0 && db == 0 {
                r = r.double();
                continue;
            }
            r = Self::add_digits(r.double_extended(), &odd, da, db).to_projective();
        }
        // The final doubling always yields the extended result. When `top`
        // is 0 this is `double(identity) + digits[0]`, which is also correct.
        Self::add_digits(r.double_extended(), &odd, a_naf[0], b_naf[0]).to_fe()
    }
}

impl Point {
    /// `-self`.
    ///
    /// Only used on public points (`-A` in signature verification), so it
    /// may stay out of line.
    pub(crate) fn neg(&self) -> Point {
        Point {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Whether this is the neutral element: `x = 0` and `y = z`. Not constant
    /// time; used on public points only.
    pub(crate) fn is_identity(&self) -> bool {
        self.x.to_bytes() == Fe::ZERO.to_bytes() && self.y.to_bytes() == self.z.to_bytes()
    }

    /// Whether the point has order dividing 8 (`[8]P` is the identity).
    pub(crate) fn is_small_order(&self) -> bool {
        self.double().double().double().is_identity()
    }

    /// Whether the point `P` lies in the prime-order subgroup, that is whether
    /// `[L]P` is the identity for the basepoint order `L`. Constant time.
    ///
    /// This is "Divide-and-Pair" (<https://eprint.iacr.org/2026/749>), like
    /// libsodium's `ge25519_is_on_main_subgroup`: a point halving and a
    /// quartic residue test, for three exponentiations in the field instead
    /// of a scalar multiplication by `L`.
    ///
    /// The group is cyclic of order `8 L`, so `P` has order dividing `L` iff
    /// it is a multiple of 8. That is the case iff `P = [2]Q` for some
    /// rational `Q` which is a multiple of 4 (both halves `Q` are or neither
    /// is: they differ by the point of order 2, itself a multiple of 4).
    /// 4 divides `p - 1`, so the degree-4 Tate pairing decides the latter: `Q`
    /// is a multiple of 4 iff its pairing with a point of order 4 is trivial.
    ///
    /// The formulas use the model `u w^2 = u^2 + A u + B`, `A = 2 (a + d)`,
    /// `B = (a - d)^2`, with `u = (a - d) (1 + y) / (1 - y)` and `w = 2 / x`.
    /// There the pairing is trivial iff `u (w +- 2i)^2` is a fourth power, for
    /// either sign.
    ///
    /// On x86-64 with BMI2 it runs in a copy compiled for `mulx`.
    pub(crate) fn is_torsion_free(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        if let Some(bmi2) = crate::x86_64::Bmi2::new() {
            return self.is_torsion_free_bmi2(bmi2);
        }
        self.is_torsion_free_impl()
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "bmi2")]
    fn is_torsion_free_bmi2_unchecked(&self) -> bool {
        self.is_torsion_free_impl()
    }

    /// [`Point::is_torsion_free_bmi2_unchecked`], safe to call with a
    /// [`crate::x86_64::Bmi2`] token.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn is_torsion_free_bmi2(&self, _: crate::x86_64::Bmi2) -> bool {
        // SAFETY: a `Bmi2` token exists only after detection of
        // `bmi2`, the feature the copy is compiled for.
        unsafe { self.is_torsion_free_bmi2_unchecked() }
    }

    #[inline(always)]
    fn is_torsion_free_impl(&self) -> bool {
        // `u = u_num / e^2` and `w = w_num / e`.
        let z_minus_y = self.z.sub(&self.y);
        let z_plus_y = self.z.add(&self.y);
        let mut e = self.x.mul(&z_minus_y);
        let e2 = e.square();
        let u_num = EDWARDS_A_MINUS_D.mul(&z_plus_y).mul(&self.x).mul(&e);
        let w_num = self.z.add(&self.z).mul(&z_minus_y);

        // Halving inverts two 2-isogenies in turn, each at the cost of a
        // square root. The first goes to the curve with `A' = -2 A` and `B' =
        // A^2 - 4 B = -16 d`: `w' = sqrt(4 u)`, which exists iff `P` has a
        // rational half, and `u' = 2 u + A - w w'`.
        let u_num2 = u_num.add(&u_num);
        let (has_half, mut w1_num) = u_num2.add(&u_num2).sqrt_or_sqrt_double();
        let u1_num = u_num2
            .add(&EDWARDS_2A_PLUS_2D.mul(&e2))
            .sub(&w_num.mul(&w1_num));

        // The second: `w'' = sqrt(u')`. If `u'` is a nonsquare, the other
        // preimage under the first isogeny has the square `B' / u'` instead,
        // whose root is `sqrt(-32 d) / sqrt(2 u')`; the denominator moves into
        // `e`.
        let (is_square, root) = u1_num.sqrt_or_sqrt_double();
        let mut w2_num = root;
        w2_num.conditional_assign(&SQRT_M32D.mul(&e2), !is_square);
        w1_num.conditional_assign(&w1_num.mul(&root), !is_square);
        e.conditional_assign(&e.mul(&root), !is_square);

        // `Q = (u'', +-w'')` with `2 u'' = w''^2 - A - w'' w'`. Any signs of
        // the roots `w'` and `w''` lead to a half of `P`.
        let u2_num_twice = w2_num
            .square()
            .sub(&EDWARDS_2A_PLUS_2D.mul(&e.square()))
            .sub(&w2_num.mul(&w1_num))
            .reduce();

        // `8 (2 u'' e^2) ((w'' + 2i) e)^2` is `u'' (w'' + 2i)^2` times `16
        // e^4`, a fourth power. The 8 is split as 2 and 4 to keep the limbs
        // small.
        let line = SQRT_M1.mul(&e.add(&e)).add(&w2_num).square();
        let line2 = line.add(&line);
        let pairing = u2_num_twice.add(&u2_num_twice).mul(&line2.add(&line2));

        // `e` is zero only for the identity and the point of order 2. Both
        // reach this with a pairing value of zero, which counts as no fourth
        // power: right for the latter, so only the identity is special.
        let is_identity = self.x.equal(&Fe::ZERO) & self.y.equal(&self.z);
        ((has_half & pairing.is_nonzero_fourth_power()) | is_identity) != 0
    }

    /// Decodes an Ed25519 point encoding (RFC 8032 section 5.1.3): `y` from
    /// the low 255 bits, `x = sqrt((y^2 - 1) / (d y^2 + 1))` with the sign
    /// bit choosing the root. Returns `None` when there is no such `x`. The
    /// encoding is not required to be canonical here; callers check that.
    /// Not constant time in the sign handling; used on public encodings.
    pub(crate) fn decompress(bytes: &[u8; 32]) -> Option<Point> {
        let y = Fe::from_bytes(bytes);
        let yy = y.square();
        let u = yy.sub(&Fe::ONE);
        let v = yy.mul(&EDWARDS_D).add(&Fe::ONE);
        let (is_square, root) = Fe::sqrt_ratio_i(&u, &v);
        if !is_square {
            return None;
        }
        // The root is nonnegative; negate it when the sign bit is set.
        let x = if bytes[31] >> 7 == 1 {
            root.neg()
        } else {
            root
        };
        Some(Point {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }

    /// `[a]self + [b]B` for public little-endian scalars below 2^255, by
    /// Straus's method over width-5 (for `self`) and width-8 (for `B`)
    /// non-adjacent forms. Variable time in the scalars and the point.
    ///
    /// Between additions the accumulator is kept projective (`T` dropped) so
    /// a doubling that is followed only by another doubling costs 3M + 4S
    /// instead of 4M + 4S; `T` is produced only by the doubling ahead of a
    /// nonzero digit.
    ///
    /// On x86-64 with BMI2 the loop runs in a copy compiled for `mulx` (see
    /// [`crate::x86_64::Bmi2`]); the arithmetic is the same code.
    pub(crate) fn double_scalar_mul_basepoint_vartime(&self, a: &[u8; 32], b: &[u8; 32]) -> Point {
        #[cfg(target_arch = "x86_64")]
        if let Some(bmi2) = crate::x86_64::Bmi2::new() {
            return self.double_scalar_mul_basepoint_vartime_bmi2(bmi2, a, b);
        }
        self.double_scalar_mul_basepoint_vartime_impl(a, b)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "bmi2")]
    fn double_scalar_mul_basepoint_vartime_bmi2_unchecked(
        &self,
        a: &[u8; 32],
        b: &[u8; 32],
    ) -> Point {
        self.double_scalar_mul_basepoint_vartime_impl(a, b)
    }

    /// [`Point::double_scalar_mul_basepoint_vartime_bmi2_unchecked`], safe to
    /// call with a [`crate::x86_64::Bmi2`] token.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn double_scalar_mul_basepoint_vartime_bmi2(
        &self,
        _: crate::x86_64::Bmi2,
        a: &[u8; 32],
        b: &[u8; 32],
    ) -> Point {
        // SAFETY: a `Bmi2` token exists only after detection of
        // `bmi2`, the feature the loop copy is compiled for.
        unsafe { self.double_scalar_mul_basepoint_vartime_bmi2_unchecked(a, b) }
    }

    #[inline(always)]
    fn double_scalar_mul_basepoint_vartime_impl(&self, a: &[u8; 32], b: &[u8; 32]) -> Point {
        Point::<ScalarMulField>::double_scalar_mul_basepoint_vartime_in(self, a, b)
    }

    /// Ed25519 encoding: the y coordinate with the sign of x in the top bit.
    ///
    /// `Fe::invert` is not inlined, so `1 / Z` reaches memory as its return
    /// slot and is wiped; `x` and `y` come from inlined multiplies and stay
    /// in registers.
    pub(crate) fn compress(&self) -> [u8; 32] {
        let mut zinv = self.z.invert();
        let x = self.x.mul(&zinv);
        let y = self.y.mul(&zinv);
        zinv.zeroize();
        let mut out = y.to_bytes();
        out[31] |= u8::from(x.is_negative()) << 7;
        out
    }

    /// The Montgomery u coordinate `(1 + y) / (1 - y) = (Z + Y) / (Z - Y)`;
    /// zero for the identity, as `0^-1 = 0`.
    ///
    /// `Z - Y` is passed to the non-inlined `Fe::invert` and its inverse is
    /// returned through memory, so both are wiped; `Z + Y` stays in
    /// registers. Takes `&self` although `Point` is `Copy`: by value, callers
    /// that wipe their point afterwards would pass an unwiped copy.
    #[allow(clippy::wrong_self_convention)]
    pub(crate) fn to_montgomery(&self) -> [u8; 32] {
        let (u, mut w) = self.montgomery_ratio();
        let mut winv = w.invert();
        let out = u.mul(&winv).to_bytes();
        w.zeroize();
        winv.zeroize();
        out
    }

    /// The numerator and denominator `(Z + Y, Z - Y)` of
    /// [`to_montgomery`](Self::to_montgomery)'s `u`, for callers that share
    /// one inversion between several quotients.
    #[inline(always)]
    pub(crate) fn montgomery_ratio(&self) -> (Fe, Fe) {
        (self.z.add(&self.y), self.z.sub(&self.y))
    }
}

/// `base[k][j - 1] = [j * 256^k] B` for `k` in `0..32`, `j` in `1..=8`, and
/// `odd[j] = [2 j + 1] B` for `j` in `0..64`.
struct Tables {
    base: [[Niels; 8]; 32],
    odd: [Niels; 64],
}

/// Constant-time table row lookup into `out`: entry `magnitude - 1` for
/// `magnitude` in `1..=8`, the identity for `0` (the only values [`select`]
/// passes). Every entry is read and merged under a mask that is all ones
/// only for the matching one.
///
/// The result goes to caller-owned storage rather than a return value, so
/// where this dispatcher is out of line (x86-64, whose AVX-512 kernel never
/// inlines, and targets without NEON) the one copy that reaches memory is
/// the caller's, which [`mul_base`] wipes. With NEON the dispatcher and the
/// kernel are always inlined and `out` stays in registers.
#[cfg(all(dryoc_edwards_neon, any(miri, test)))]
#[inline(always)]
fn select_row(row: &[Niels; 8], magnitude: u8, out: &mut Niels) {
    edwards25519_neon::select_row(row, magnitude, out)
}

/// [`select_row`] without NEON: the AVX-512 kernel where available, else
/// [`select_row_scalar`].
#[cfg(not(dryoc_edwards_neon))]
fn select_row(row: &[Niels; 8], magnitude: u8, out: &mut Niels) {
    #[cfg(target_arch = "x86_64")]
    if let Some(avx512) = crate::x86_64::Avx512::new() {
        return edwards25519_x86_64::select_row(avx512, row, magnitude, out);
    }
    select_row_scalar(row, magnitude, out)
}

/// [`select_row`] with scalar masking, one limb at a time.
#[cfg_attr(dryoc_edwards_neon, allow(dead_code))]
fn select_row_scalar(row: &[Niels; 8], magnitude: u8, out: &mut Niels) {
    let mut acc = Niels::IDENTITY;
    for (j, entry) in row.iter().enumerate() {
        acc =
            Niels::conditional_select(&acc, entry, crate::utils::ct_eq_u8(magnitude, j as u8 + 1));
    }
    *out = acc;
}

/// Selects `[digit * 256^k] B` for `digit` in `-8..=8` from `row` in the
/// field `F`, with `entry` as the lookup's storage, without revealing the
/// digit through timing or memory access.
#[cfg(not(all(dryoc_edwards_neon, not(miri))))]
#[inline(always)]
fn select<F: Field>(row: &[Niels; 8], digit: i8, entry: &mut Niels) -> Niels<F> {
    let (magnitude, negate) = magnitude_and_sign(digit);
    select_row(row, magnitude, entry);
    Niels::from_table(entry, negate)
}

/// `|digit|` and a mask that is all ones when `digit` is negative, without
/// a branch.
#[inline(always)]
fn magnitude_and_sign(digit: i8) -> (u8, u64) {
    let negative = ((digit as i16) >> 8) as u8 & 1;
    // |digit| via the two's complement identity (d ^ m) - m for m in {0, -1}.
    let sign_mask = 0u8.wrapping_sub(negative);
    let magnitude = ((digit as u8) ^ sign_mask).wrapping_sub(sign_mask);
    (magnitude, 0u64.wrapping_sub(u64::from(negative)))
}

/// Signed radix-16 digits of a little-endian scalar below 2^255, each in
/// `-8..=8`, with `sum(d[i] * 16^i)` equal to the scalar.
fn radix16(scalar: &[u8; 32], digits: &mut [i8; 64]) {
    // Bias each nibble by 8. The word addition propagates exactly the
    // carries of centering each digit into -8..=7, sixteen digits at once.
    let mut carry = false;
    for (src, dst) in scalar
        .as_chunks::<8>()
        .0
        .iter()
        .zip(digits.as_chunks_mut::<16>().0)
    {
        let (biased, c0) = u64::from_le_bytes(*src).overflowing_add(0x8888_8888_8888_8888);
        let (biased, c1) = biased.overflowing_add(u64::from(carry));
        carry = c0 | c1;
        for (i, digit) in dst.iter_mut().enumerate() {
            *digit = ((biased >> (4 * i)) & 15) as i8 - 8;
        }
    }
    // The top digit is not centered: a carry out of it contributes 16.
    digits[63] += i8::from(carry) << 4;
}

/// Width-`W` non-adjacent form of a little-endian scalar below 2^255: digits
/// are odd and in `-2^(W-1)..2^(W-1)`, with at least `W - 1` zeros after each
/// nonzero digit. Variable time; for public scalars, so it may stay out of
/// line (it is at opt-level `z` and `s` on x86-64).
fn naf<const W: usize>(scalar: &[u8; 32]) -> [i8; 256] {
    let mut words = [0u64; 5];
    for (word, chunk) in words.iter_mut().zip(scalar.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*chunk);
    }
    let width = 1u64 << W;
    let window_mask = width - 1;

    let mut digits = [0i8; 256];
    let mut pos = 0;
    let mut carry = 0u64;
    while pos < 256 {
        let idx = pos / 64;
        let bit = pos % 64;
        let bits = if bit < 64 - W {
            words[idx] >> bit
        } else {
            (words[idx] >> bit) | (words[idx + 1] << (64 - bit))
        };
        let window = carry + (bits & window_mask);
        if window & 1 == 0 {
            pos += 1;
            continue;
        }
        if window < width / 2 {
            carry = 0;
            digits[pos] = window as i8;
        } else {
            carry = 1;
            digits[pos] = (window as i8).wrapping_sub(width as i8);
        }
        pos += W;
    }
    digits
}

/// `[scalar] B` for a little-endian `scalar` below 2^255: either a value
/// reduced modulo the group order or a clamped X25519/Ed25519 secret scalar.
///
/// On x86-64, AVX-512IFMA evaluates the odd and even accumulators together.
/// The BMI2 fallback compiles the scalar loop for `mulx`.
pub(crate) fn mul_base(scalar: &[u8; 32]) -> Point {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if let Some(ifma) = crate::x86_64::Avx512Ifma::new() {
        return fixed_base_ifma::mul_base(ifma, scalar);
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(bmi2) = crate::x86_64::Bmi2::new() {
        return mul_base_bmi2(bmi2, scalar);
    }
    mul_base_impl(scalar)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2")]
fn mul_base_bmi2_unchecked(scalar: &[u8; 32]) -> Point {
    mul_base_impl(scalar)
}

/// [`mul_base_bmi2_unchecked`], safe to call with a [`crate::x86_64::Bmi2`]
/// token.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn mul_base_bmi2(_: crate::x86_64::Bmi2, scalar: &[u8; 32]) -> Point {
    // SAFETY: a `Bmi2` token exists only after detection of `bmi2`,
    // the feature the loop copy is compiled for.
    unsafe { mul_base_bmi2_unchecked(scalar) }
}

#[inline(always)]
fn mul_base_impl(scalar: &[u8; 32]) -> Point {
    let mut digits = [0i8; 64];
    radix16(scalar, &mut digits);
    #[cfg(not(all(dryoc_edwards_neon, not(miri))))]
    let table = &TABLES.base;

    // sum over odd digits, times 16, plus the sum over even digits. Each
    // row's two lookups (its odd and its even digit) are issued one addition
    // ahead of their use: the lookup runs on the vector unit and the
    // addition on the scalar multipliers, and the addition's ~800
    // instructions would otherwise keep the next lookup outside the
    // out-of-order window. The digit sequence is fixed, so this changes no
    // data-dependent behaviour.
    //
    // Without NEON, the lookup storage `entry` is the only storage whose
    // address reaches memory: it is passed to the out-of-line `select_row`,
    // so it is wiped once at the end. With NEON the lookup is always inlined
    // and it stays in registers and spill slots like the looked-up entries,
    // the points and the field temporaries, which cannot be reliably wiped;
    // wiping them would only force them into memory. The `zeroize` calls,
    // out of line at opt-level `z`, only get `&mut` to the storage they
    // wipe.
    //
    // On non-Windows AArch64 each loop body starts on a 64-byte boundary: with
    // the head wherever unrelated code left it, this function measured up to
    // 12% slower on Neoverse V3 (more backend stalls, same instructions).
    macro_rules! align_body {
        () => {
            // Windows ARM64 unwind ranges must have a length LLVM can compute.
            #[cfg(all(target_arch = "aarch64", not(target_os = "windows"), not(miri)))]
            // SAFETY: an assembler alignment directive: it emits only `nop`
            // padding, reads and writes no register, memory or flag.
            unsafe {
                core::arch::asm!(".p2align 6", options(nomem, nostack, preserves_flags))
            };
        };
    }
    // The odd-digit and even-digit sums are two independent accumulators,
    // interleaved so each addition's multiplies fill the other's carry
    // chains; they are combined as `16 * odd + even` at the end. On AArch64
    // they are four-limb points (see [`ScalarMulField`]); the looked-up
    // entries convert (and are negated) on the way in.
    #[cfg(not(all(dryoc_edwards_neon, not(miri))))]
    let mut entry = Niels::IDENTITY;
    // With NEON on AArch64 the rows come from the four-limb copy of the
    // table, which needs no conversion, and both digits of a row are
    // selected in one pass over it, sharing its loads.
    // A macro rather than a closure: a closure may stay out of line, and
    // then returns the looked-up entries through a stack slot.
    #[cfg(all(dryoc_edwards_neon, not(miri)))]
    macro_rules! lookup {
        ($k:expr) => {{
            let (odd_magnitude, odd_negate) = magnitude_and_sign(digits[2 * $k + 1]);
            let (even_magnitude, even_negate) = magnitude_and_sign(digits[2 * $k]);
            let (odd, even) = edwards25519_neon::select_row64_pair(
                &tables::BASE64[$k],
                odd_magnitude,
                even_magnitude,
            );
            (
                odd.conditional_negate(odd_negate),
                even.conditional_negate(even_negate),
            )
        }};
    }
    #[cfg(not(all(dryoc_edwards_neon, not(miri))))]
    macro_rules! lookup {
        ($k:expr) => {
            (
                select(&table[$k], digits[2 * $k + 1], &mut entry),
                select(&table[$k], digits[2 * $k], &mut entry),
            )
        };
    }
    #[cfg(all(dryoc_edwards_neon, not(miri)))]
    let (mut odd, mut even, start) = {
        let (a, b) = lookup!(0);
        (a.to_point(), b.to_point(), 1)
    };
    #[cfg(not(all(dryoc_edwards_neon, not(miri))))]
    let (mut odd, mut even, start) = {
        let identity = Point::<ScalarMulField>::IDENTITY;
        (identity, identity, 0)
    };
    const HALF: bool = cfg!(all(dryoc_edwards_neon, not(miri)));
    let mut next = lookup!(start);
    for k in start..32 {
        align_body!();
        let (entry_odd, entry_even) = next;
        if k + 1 < 32 {
            next = lookup!(k + 1);
        }
        odd = odd.add_niels_scaled::<HALF>(&entry_odd);
        even = even.add_niels_scaled::<HALF>(&entry_even);
    }
    #[cfg(not(dryoc_edwards_neon))]
    entry.zeroize();
    let p = odd
        .double()
        .double()
        .double()
        .double()
        .add_projective_niels(&even.to_projective_niels())
        .to_fe();

    digits.zeroize();
    p
}

/// Hand-built Edwards25519 encodings and points shared by the point-validation
/// tests of several modules.
#[cfg(test)]
pub(crate) mod test_vectors {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use curve25519_dalek::edwards::EdwardsPoint;

    /// The identity `(0, 1)`: `y = 1` with the sign bit clear.
    pub(crate) const IDENTITY: [u8; 32] = {
        let mut point = [0u8; 32];
        point[0] = 1;
        point
    };

    /// `y = p + 1`: a non-canonical alternate encoding of the identity.
    pub(crate) const NONCANONICAL_IDENTITY: [u8; 32] = {
        let mut point = [0xff; 32];
        point[0] = 0xee;
        point[31] = 0x7f;
        point
    };

    /// A point of order 8.
    pub(crate) fn torsion_point() -> EdwardsPoint {
        EIGHT_TORSION[1]
    }

    /// The basepoint plus [`torsion_point`]: neither small-order nor
    /// torsion-free.
    pub(crate) fn mixed_order_point() -> EdwardsPoint {
        ED25519_BASEPOINT_POINT + torsion_point()
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use curve25519_dalek::scalar::Scalar;

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::{XorShift64, hex_array as hex};

    /// The basepoint order `L`, `2^252` plus
    /// `27742317777372353535851937790883648493`.
    const GROUP_ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    /// The constants of the subgroup check match their definitions.
    #[test]
    fn test_subgroup_check_constants() {
        let small = |n: u64| Fe([n, 0, 0, 0, 0]);
        assert_eq!(
            EDWARDS_A_MINUS_D.add(&EDWARDS_D).to_bytes(),
            Fe::ONE.neg().to_bytes()
        );
        assert_eq!(
            EDWARDS_2A_PLUS_2D.add(&small(2)).to_bytes(),
            EDWARDS_D.add(&EDWARDS_D).to_bytes()
        );
        assert_eq!(
            SQRT_M32D.square().to_bytes(),
            EDWARDS_D.mul(&small(32)).neg().to_bytes()
        );
        for constant in [EDWARDS_A_MINUS_D, EDWARDS_2A_PLUS_2D, SQRT_M32D] {
            assert_eq!(constant.0, Fe::from_bytes(&constant.to_bytes()).0);
        }
    }

    /// `2d` really is twice `-121665 / 121666`.
    #[test]
    fn test_curve_constant() {
        // d * 121666 = -121665.
        let d = EDWARDS_D2.mul(&Fe::from_bytes(&{
            // 2^-1 = (p + 1) / 2.
            let mut half = [0u8; 32];
            half[0] = 0xf7;
            half[1..31].fill(0xff);
            half[31] = 0x3f;
            half
        }));
        let m121666 = Fe([121666, 0, 0, 0, 0]);
        let m121665 = Fe([121665, 0, 0, 0, 0]);
        assert_eq!(d.mul(&m121666).to_bytes(), m121665.neg().to_bytes());
    }

    /// The affine point a Niels entry encodes: `y = (P + M) / 2`,
    /// `x = (P - M) / 2` for `P = y + x`, `M = y - x`; also checks that
    /// `xy2d` is `2 d x y` for that `(x, y)`.
    fn niels_to_point(entry: &Niels) -> Point {
        // 2^-1 = (p + 1) / 2.
        let two_inv = Fe::from_bytes(&{
            let mut half = [0u8; 32];
            half[0] = 0xf7;
            half[1..31].fill(0xff);
            half[31] = 0x3f;
            half
        });
        let y = entry.y_plus_x.add(&entry.y_minus_x).mul(&two_inv);
        let x = entry.y_plus_x.sub(&entry.y_minus_x).mul(&two_inv);
        assert_eq!(
            entry.xy2d.to_bytes(),
            x.mul(&y).mul(&EDWARDS_D2).to_bytes(),
            "xy2d"
        );
        Point {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        }
    }

    /// The canonical affine Niels form of a curve25519-dalek point, derived
    /// independently of [`TABLES`]: the point is decoded from dalek's
    /// encoding and each coordinate reduced to canonical limbs.
    fn niels_from_dalek(point: curve25519_dalek::EdwardsPoint) -> Niels {
        let p = Point::decompress(&point.compress().to_bytes()).expect("valid dalek point");
        let zinv = p.z.invert();
        let x = p.x.mul(&zinv);
        let y = p.y.mul(&zinv);
        let canonical = |v: Fe| Fe::from_bytes(&v.to_bytes());
        Niels {
            y_plus_x: canonical(y.add(&x)),
            y_minus_x: canonical(y.sub(&x)),
            xy2d: canonical(x.mul(&y).mul(&EDWARDS_D2)),
        }
    }

    /// Every limb of every fixed-base table entry equals the canonical Niels
    /// form of the basepoint multiple it claims to be, as computed by dalek.
    #[test]
    fn test_table_matches_dalek() {
        let limbs = |n: &Niels| [n.y_plus_x.0, n.y_minus_x.0, n.xy2d.0];
        let mut scale = Scalar::ONE;
        for (k, row) in TABLES.base.iter().enumerate() {
            for (j, entry) in row.iter().enumerate() {
                let multiple = ED25519_BASEPOINT_TABLE * &(scale * Scalar::from(j as u64 + 1));
                assert_eq!(
                    limbs(entry),
                    limbs(&niels_from_dalek(multiple)),
                    "base[{k}][{j}]"
                );
                assert_eq!(
                    niels_to_point(entry).compress(),
                    multiple.compress().to_bytes(),
                    "base[{k}][{j}]"
                );
            }
            scale *= Scalar::from(256u64);
        }
    }

    /// Every limb of every odd-multiple entry used by the double-scalar
    /// multiplication equals the canonical Niels form of `[2 j + 1] B`.
    #[test]
    fn test_odd_table_matches_dalek() {
        let limbs = |n: &Niels| [n.y_plus_x.0, n.y_minus_x.0, n.xy2d.0];
        for (j, entry) in TABLES.odd.iter().enumerate() {
            let multiple = ED25519_BASEPOINT_TABLE * &Scalar::from(2 * j as u64 + 1);
            assert_eq!(limbs(entry), limbs(&niels_from_dalek(multiple)), "odd {j}");
            assert_eq!(
                niels_to_point(entry).compress(),
                multiple.compress().to_bytes(),
                "odd {j}"
            );
        }
        assert_eq!(limbs(&TABLES.odd[0]), limbs(&TABLES.base[0][0]));
    }

    /// `[s]B` agrees with dalek for random reduced scalars, clamped-style
    /// scalars and the edges of the scalar range, in both encodings.
    #[test]
    fn test_mul_base_matches_dalek() {
        let mut rng = XorShift64::new(0x1234_5678_9abc_def1);
        let mut scalars: Vec<[u8; 32]> = vec![
            [0; 32],
            {
                let mut one = [0u8; 32];
                one[0] = 1;
                one
            },
            (Scalar::ZERO - Scalar::ONE).to_bytes(),
            hex("0000000000000000000000000000000000000000000000000000000000000010"),
        ];
        for i in 0..if cfg!(miri) { 4 } else { 1000 } {
            let mut k = rng.next_bytes32();
            if i % 2 == 0 {
                // Clamped secret scalars are passed unreduced (2^254 <= k <
                // 2^255).
                k[0] &= 248;
                k[31] &= 127;
                k[31] |= 64;
                scalars.push(k);
            } else {
                scalars.push(Scalar::from_bytes_mod_order(k).to_bytes());
            }
        }
        for k in scalars {
            let expected = ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(k);
            let p = mul_base(&k);
            assert_eq!(p.compress(), expected.compress().to_bytes(), "{k:02x?}");
            assert_eq!(
                p.to_montgomery(),
                expected.to_montgomery().to_bytes(),
                "{k:02x?}"
            );
        }
    }

    /// RFC 8032 section 7.1 test 1: the public key of the all-zero-ish seed.
    #[test]
    #[cfg(feature = "alloc")]
    fn test_rfc8032_public_key() {
        // Secret scalar a for seed 9d61b19d...; a = clamp(SHA-512(seed)[..32]).
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let mut h = crate::sha512::Sha512::compute_to_vec(&seed);
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
        let a = Scalar::from_bytes_mod_order(h[..32].try_into().unwrap()).to_bytes();
        assert_eq!(
            mul_base(&a).compress(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
    }

    /// Unreduced scalars at the top of the `< 2^255` range and radix-16
    /// carry patterns (every digit 8, alternating carries, a carry into the
    /// top nibble): `2^255 - 1`, `p`, `L - 1`, `L`, `L + 1`, `2^254` and the
    /// repeated-byte patterns, against dalek's reduction modulo `L`.
    #[test]
    fn test_mul_base_scalar_boundaries() {
        let mut scalars: Vec<[u8; 32]> = vec![
            hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
            GROUP_ORDER,
            hex("eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
            hex("0000000000000000000000000000000000000000000000000000000000000040"),
            hex("0800000000000000000000000000000000000000000000000000000000000000"),
            hex("0000000000000000000000000000000000000000000000000000000000000008"),
        ];
        for (fill, top) in [
            (0x88u8, 0x78u8),
            (0x78, 0x78),
            (0xf8, 0x7f),
            (0x08, 0x08),
            (0x80, 0x78),
            (0x87, 0x78),
            (0xff, 0x0f),
            (0x00, 0x7f),
        ] {
            let mut k = [fill; 32];
            k[31] = top;
            scalars.push(k);
        }
        for k in scalars {
            assert!(k[31] < 0x80);
            let expected = ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(k);
            let p = mul_base(&k);
            assert_eq!(p.compress(), expected.compress().to_bytes(), "{k:02x?}");
            assert_eq!(
                p.to_montgomery(),
                expected.to_montgomery().to_bytes(),
                "{k:02x?}"
            );
        }
    }

    #[test]
    fn radix16_propagates_through_all_word_boundaries() {
        // The initial 8 generates a carry that each following 7 propagates.
        let mut scalar = [0x77; 32];
        scalar[0] = 0x78;
        let mut digits = [0; 64];
        radix16(&scalar, &mut digits);
        assert_eq!(digits[..63], [-8; 63]);
        assert_eq!(digits[63], 8);
    }

    /// `[s]B` agrees with dalek for scalars built from chosen signed radix-16
    /// digits, so every row's odd and even digits take every pair in
    /// `-8..=7`: equal and differing magnitudes, zeros beside nonzeros and
    /// opposing signs. The top digit stays in `1..=7` to keep `s` in
    /// `0..2^255`.
    #[test]
    fn test_mul_base_mixed_digit_pairs() {
        for p in (0..256usize).step_by(if cfg!(miri) { 64 } else { 1 }) {
            let mut digits = [0i8; 64];
            for (k, row) in digits.as_chunks_mut::<2>().0.iter_mut().enumerate() {
                let pair = (p + 7 * k) % 256;
                row[0] = (pair % 16) as i8 - 8;
                row[1] = (pair / 16) as i8 - 8;
            }
            digits[63] = 1 + digits[63].rem_euclid(7);
            let mut k = [0u8; 32];
            let mut carry = 0i32;
            for (i, byte) in k.iter_mut().enumerate() {
                let v = i32::from(digits[2 * i]) + 16 * i32::from(digits[2 * i + 1]) + carry;
                *byte = v.rem_euclid(256) as u8;
                carry = v.div_euclid(256);
            }
            assert_eq!(carry, 0);
            let mut actual = [0; 64];
            radix16(&k, &mut actual);
            assert_eq!(actual, digits, "{k:02x?}");
            let expected = ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(k);
            assert_eq!(
                mul_base(&k).compress(),
                expected.compress().to_bytes(),
                "{k:02x?}"
            );
        }
    }

    /// `add_digits` adds `da * A + db * B` for every NAF digit pair the
    /// double-scalar multiplication can produce (odd `da` in `-15..=15`, odd
    /// `db` in `-127..=127`, and zeros), checking the odd-multiple cache, the
    /// negation branches and every `TABLES.odd` entry in use, in radix 2^51
    /// and in the field the scalar multiplications use.
    #[test]
    fn test_add_digits_matches_dalek() {
        use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
        use curve25519_dalek::edwards::EdwardsPoint;
        use curve25519_dalek::traits::Identity;

        fn check<F: Field>(a: &Point, q: &Point, expected: &[(i8, i8, [u8; 32])]) {
            let odd = Point::<F>::from_public(a).odd_multiples_niels();
            let q = Point::<F>::from_public(q);
            for (da, db, encoded) in expected {
                let actual = Point::add_digits(q, &odd, *da, *db).to_fe();
                assert_eq!(actual.compress(), *encoded, "da {da}, db {db}");
            }
        }

        let mut rng = XorShift64::new(0x7137_4491_23ef_65cd);
        let a_scalar = Scalar::from_bytes_mod_order(rng.next_bytes32());
        let q_scalar = Scalar::from_bytes_mod_order(rng.next_bytes32());
        let dalek_a: EdwardsPoint = ED25519_BASEPOINT_TABLE * &a_scalar;
        let dalek_q: EdwardsPoint = ED25519_BASEPOINT_TABLE * &q_scalar;
        let a = Point::decompress(&dalek_a.compress().to_bytes()).unwrap();
        let q = Point::decompress(&dalek_q.compress().to_bytes()).unwrap();

        // `d * p` for every `d` in `-width..=width`, at index `d + width`,
        // by repeated addition: a dalek scalar multiplication per digit pair
        // took over a minute in unoptimized x86-64 builds.
        let multiples = |p: EdwardsPoint, width: i8| {
            let mut positive = vec![EdwardsPoint::identity()];
            for _ in 0..width {
                let last = positive[positive.len() - 1];
                positive.push(last + p);
            }
            let negative = positive[1..].iter().rev().map(|m| -m);
            negative.chain(positive.iter().copied()).collect::<Vec<_>>()
        };
        let index = |d: i8, width: i8| usize::try_from(i16::from(d) + i16::from(width)).unwrap();
        let a_multiples = multiples(dalek_a, 15);
        let b_multiples = multiples(ED25519_BASEPOINT_POINT, 127);

        // Miri covers zero, both signs and the extrema; native tests cover
        // every digit pair.
        let digits = |width: i8| {
            (-width..=width)
                .filter(move |d| d % 2 != 0 && (!cfg!(miri) || d.abs() == 1 || d.abs() == width))
                .chain([0])
        };
        let expected: Vec<(i8, i8, [u8; 32])> = digits(15)
            .flat_map(|da| digits(127).map(move |db| (da, db)))
            .map(|(da, db)| {
                let sum = dalek_q + a_multiples[index(da, 15)] + b_multiples[index(db, 127)];
                (da, db, sum.compress().to_bytes())
            })
            .collect();
        check::<Fe>(&a, &q, &expected);
        check::<ScalarMulField>(&a, &q, &expected);
    }

    /// Doubling, negation, cached and fixed-base addition and the
    /// double-scalar multiplication agree with dalek on every eight-torsion
    /// point and on mixed-order points, including the scalar pair `(0, 0)`
    /// and scalars at the top of the range on a prime-order point.
    #[test]
    fn test_torsion_and_mixed_order_operations_match_dalek() {
        use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
        use curve25519_dalek::edwards::EdwardsPoint;
        use curve25519_dalek::traits::IsIdentity;

        let mut rng = XorShift64::new(0x2b8c_5fa1_9d4e_7301);
        let mut rnd_scalar = || Scalar::from_bytes_mod_order(rng.next_bytes32());
        let prime_order: EdwardsPoint = ED25519_BASEPOINT_TABLE * &rnd_scalar();
        let mut cases: Vec<EdwardsPoint> = EIGHT_TORSION.to_vec();
        cases.extend(EIGHT_TORSION.iter().map(|t| prime_order + t));
        let ours = |p: &EdwardsPoint| Point::decompress(&p.compress().to_bytes()).unwrap();
        let encoded = |p: &EdwardsPoint| p.compress().to_bytes();

        let scalar_pairs: Vec<(Scalar, Scalar)> = {
            let mut pairs = vec![
                (Scalar::ZERO, Scalar::ZERO),
                (Scalar::ONE, Scalar::ZERO),
                (Scalar::ZERO, Scalar::ONE),
                (Scalar::from(7u64), Scalar::from(3u64)),
                (Scalar::from(8u64), Scalar::ZERO),
                (Scalar::ZERO - Scalar::ONE, Scalar::ZERO - Scalar::ONE),
            ];
            pairs.push((rnd_scalar(), rnd_scalar()));
            pairs
        };

        for dalek_point in &cases {
            let point = ours(dalek_point);
            let label = encoded(dalek_point);
            assert_eq!(point.compress(), label);
            assert_eq!(
                point.neg().compress(),
                encoded(&-dalek_point),
                "neg {label:02x?}"
            );
            assert_eq!(
                point.double().compress(),
                encoded(&(dalek_point + dalek_point)),
                "double {label:02x?}"
            );
            assert_eq!(
                point.add_niels(&TABLES.odd[0]).compress(),
                encoded(&(dalek_point + ED25519_BASEPOINT_POINT)),
                "add B {label:02x?}"
            );
            for other in &cases {
                assert_eq!(
                    point
                        .add_projective_niels(&ours(other).to_projective_niels())
                        .compress(),
                    encoded(&(dalek_point + other)),
                    "add {label:02x?} + {:02x?}",
                    encoded(other)
                );
            }
            for (a, b) in &scalar_pairs {
                let expected = EdwardsPoint::vartime_double_scalar_mul_basepoint(a, dalek_point, b);
                let actual =
                    point.double_scalar_mul_basepoint_vartime(&a.to_bytes(), &b.to_bytes());
                assert_eq!(
                    actual.compress(),
                    expected.compress().to_bytes(),
                    "straus {label:02x?}, a {:02x?}, b {:02x?}",
                    a.to_bytes(),
                    b.to_bytes()
                );
                assert_eq!(actual.is_identity(), expected.is_identity());
            }
        }

        // Scalars at the top of the accepted range on a prime-order point,
        // where reduction modulo L does not change the result: 2^255 - 1,
        // L, L - 1, and the (0, 0) pair.
        let point = ours(&prime_order);
        let top = hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let l_minus_1 = (Scalar::ZERO - Scalar::ONE).to_bytes();
        for (a, b) in [
            (top, top),
            (GROUP_ORDER, GROUP_ORDER),
            (top, [0; 32]),
            ([0; 32], top),
            (l_minus_1, GROUP_ORDER),
            ([0; 32], [0; 32]),
        ] {
            let expected = EdwardsPoint::vartime_double_scalar_mul_basepoint(
                &Scalar::from_bytes_mod_order(a),
                &prime_order,
                &Scalar::from_bytes_mod_order(b),
            );
            let actual = point.double_scalar_mul_basepoint_vartime(&a, &b);
            assert_eq!(
                actual.compress(),
                expected.compress().to_bytes(),
                "a {a:02x?}, b {b:02x?}"
            );
        }
        assert!(
            point
                .double_scalar_mul_basepoint_vartime(&[0; 32], &[0; 32])
                .is_identity()
        );
        assert!(
            point
                .double_scalar_mul_basepoint_vartime(&GROUP_ORDER, &GROUP_ORDER)
                .is_identity()
        );
    }

    /// Decompression, negation, full addition and the double-base
    /// multiplication agree with dalek on random points and scalars, and the
    /// subgroup check classifies prime-order, small-order and mixed-order
    /// points like dalek's `is_torsion_free`.
    #[test]
    fn test_vartime_operations_match_dalek() {
        use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
        use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
        use curve25519_dalek::traits::IsIdentity;

        let mut rng = XorShift64::new(0x0f1e_2d3c_4b5a_6978);
        let mut rnd_scalar = || Scalar::from_bytes_mod_order(rng.next_bytes32());

        for i in 0..if cfg!(miri) { 4 } else { 200 } {
            let a = rnd_scalar();
            let b = rnd_scalar();
            let point_scalar = rnd_scalar();
            let dalek_point: EdwardsPoint = ED25519_BASEPOINT_TABLE * &point_scalar;
            let encoded = dalek_point.compress().to_bytes();
            let point = Point::decompress(&encoded).expect("valid point");
            assert_eq!(point.compress(), encoded, "decompress {i}");

            let expected = EdwardsPoint::vartime_double_scalar_mul_basepoint(&a, &dalek_point, &b);
            let actual = point.double_scalar_mul_basepoint_vartime(&a.to_bytes(), &b.to_bytes());
            assert_eq!(
                actual.compress(),
                expected.compress().to_bytes(),
                "straus {i}"
            );

            let negated = point.add_projective_niels(&point.neg().to_projective_niels());
            assert!(negated.is_identity(), "neg/add {i}");
            assert!(
                point
                    .add_projective_niels(&point.to_projective_niels().neg())
                    .is_identity(),
                "cached neg {i}"
            );
            assert_eq!(
                point
                    .add_projective_niels(&point.to_projective_niels())
                    .compress(),
                (dalek_point + dalek_point).compress().to_bytes(),
                "cached add {i}"
            );
            assert_eq!(
                point.to_projective().double().double_extended().compress(),
                (dalek_point + dalek_point + dalek_point + dalek_point)
                    .compress()
                    .to_bytes(),
                "projective double {i}"
            );
            // Scalars whose only nonzero NAF digit is at index 0 (the loop
            // body never runs; the final step alone produces the result).
            for (sa, sb) in [(1u64, 0u64), (0, 1), (1, 1)] {
                let sa = Scalar::from(sa);
                let sb = Scalar::from(sb);
                assert_eq!(
                    point
                        .double_scalar_mul_basepoint_vartime(&sa.to_bytes(), &sb.to_bytes())
                        .compress(),
                    EdwardsPoint::vartime_double_scalar_mul_basepoint(&sa, &dalek_point, &sb)
                        .compress()
                        .to_bytes(),
                    "digit-0-only {i}"
                );
            }
            // Only the basepoint part.
            assert_eq!(
                Point::IDENTITY
                    .double_scalar_mul_basepoint_vartime(&[0; 32], &b.to_bytes())
                    .compress(),
                (ED25519_BASEPOINT_TABLE * &b).compress().to_bytes(),
                "basepoint only {i}"
            );
        }

        // Subgroup membership on prime-order, torsion and mixed points.
        let mut cases: Vec<EdwardsPoint> = vec![ED25519_BASEPOINT_POINT];
        for _ in 0..if cfg!(miri) { 2 } else { 16 } {
            cases.push(ED25519_BASEPOINT_TABLE * &rnd_scalar());
        }
        let prime_order = cases.clone();
        for torsion in EIGHT_TORSION {
            cases.push(torsion);
            for p in &prime_order {
                cases.push(p + torsion);
            }
        }
        for dalek_point in cases {
            let encoded = dalek_point.compress().to_bytes();
            let point = Point::decompress(&encoded).expect("valid point");
            assert_eq!(
                point.is_identity(),
                dalek_point.is_identity(),
                "{encoded:02x?}"
            );
            assert_eq!(
                point.is_small_order(),
                dalek_point.is_small_order(),
                "{encoded:02x?}"
            );
            assert_eq!(
                point.is_torsion_free(),
                dalek_point.is_torsion_free(),
                "{encoded:02x?}"
            );
        }

        // Non-square encodings are rejected exactly when dalek rejects them.
        for _ in 0..if cfg!(miri) { 8 } else { 200 } {
            let bytes = rng.next_bytes32();
            let ours = Point::decompress(&bytes);
            let theirs = CompressedEdwardsY(bytes).decompress();
            assert_eq!(ours.is_some(), theirs.is_some(), "{bytes:02x?}");
            if let (Some(p), Some(d)) = (ours, theirs) {
                assert_eq!(p.compress(), d.compress().to_bytes());
                assert_eq!(p.is_torsion_free(), d.is_torsion_free(), "{bytes:02x?}");
                // The same point with `Z != 1`.
                let p = p
                    .double()
                    .add_projective_niels(&p.neg().to_projective_niels());
                assert_eq!(p.is_torsion_free(), d.is_torsion_free(), "{bytes:02x?}");
            }
        }
    }

    /// Runs a table lookup into storage that starts as garbage, so a lookup
    /// that leaves part of its output unwritten is caught.
    #[cfg(any(target_arch = "x86_64", dryoc_edwards_neon))]
    fn lookup(f: impl FnOnce(&mut Niels)) -> [[u64; 5]; 3] {
        let garbage = Fe([u64::MAX; 5]);
        let mut out = Niels {
            y_plus_x: garbage,
            y_minus_x: garbage,
            xy2d: garbage,
        };
        f(&mut out);
        [out.y_plus_x.0, out.y_minus_x.0, out.xy2d.0]
    }

    /// Checks that `backend` returns exactly the limbs the scalar lookup does
    /// for every table row and every digit magnitude `0..=8`, including the
    /// identity for 0, and that the production dispatch agrees with both.
    #[cfg(any(target_arch = "x86_64", dryoc_edwards_neon))]
    fn check_select_row_matches_scalar(backend: impl Fn(&[Niels; 8], u8, &mut Niels)) {
        let limbs = |n: &Niels| [n.y_plus_x.0, n.y_minus_x.0, n.xy2d.0];
        for (k, row) in TABLES.base.iter().enumerate() {
            for magnitude in 0..=8u8 {
                let expected = lookup(|out| select_row_scalar(row, magnitude, out));
                let selected = lookup(|out| backend(row, magnitude, out));
                assert_eq!(selected, expected, "row {k}, magnitude {magnitude}");
                assert_eq!(
                    lookup(|out| select_row(row, magnitude, out)),
                    expected,
                    "row {k}, magnitude {magnitude}"
                );
                if magnitude == 0 {
                    assert_eq!(expected, limbs(&Niels::IDENTITY));
                } else {
                    assert_eq!(expected, limbs(&row[usize::from(magnitude) - 1]));
                }
            }
        }
    }

    /// The AVX-512 lookup equals the scalar one for every table row and
    /// every digit magnitude `0..=8`, including the identity for 0, and the
    /// production dispatch agrees with both.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_avx512_select_row_matches_scalar() {
        let Some(avx512) = crate::x86_64::Avx512::new() else {
            return;
        };
        check_select_row_matches_scalar(|row, magnitude, out| {
            edwards25519_x86_64::select_row(avx512, row, magnitude, out)
        });
    }

    /// The fused four-limb NEON lookup in `BASE64` returns the scalar
    /// lookup's entries in four limbs, for every row and every pair of digit
    /// magnitudes in `0..=8` (the identity for 0), equal or not, which also
    /// checks the table's scaling by comparing to field multiplication by 1/2.
    #[cfg(all(dryoc_edwards_neon, not(miri)))]
    #[test]
    fn test_neon_select_row64_pair_matches_scalar() {
        let m = (1u64 << 51) - 1;
        let half = Fe([m - 8, m, m, m, m >> 1]);
        let limb_words = |f: &Fe| Fe64::from_bytes(&f.mul(&half).to_bytes()).0;
        let four = |n: &Niels| {
            [
                limb_words(&n.y_plus_x),
                limb_words(&n.y_minus_x),
                limb_words(&n.xy2d),
            ]
        };
        for (k, row) in TABLES.base.iter().enumerate() {
            let mut expected = [Niels::IDENTITY; 9];
            for (magnitude, entry) in expected.iter_mut().enumerate() {
                select_row_scalar(row, magnitude as u8, entry);
            }
            for a in 0..=8u8 {
                for b in 0..=8u8 {
                    let (got_a, got_b) =
                        edwards25519_neon::select_row64_pair(&tables::BASE64[k], a, b);
                    let limbs = |n: &Niels<Fe64>| [n.y_plus_x.0, n.y_minus_x.0, n.xy2d.0];
                    assert_eq!(
                        [limbs(&got_a), limbs(&got_b)],
                        [
                            four(&expected[usize::from(a)]),
                            four(&expected[usize::from(b)])
                        ],
                        "row {k}, magnitudes {a} and {b}"
                    );
                }
            }
        }
    }

    /// The NEON row lookup returns exactly the limbs the scalar one does
    /// for every table row and every digit magnitude `0..=8`, including the
    /// identity for 0, and the production dispatch agrees with both.
    #[cfg(dryoc_edwards_neon)]
    #[test]
    fn test_neon_select_row_matches_scalar() {
        check_select_row_matches_scalar(edwards25519_neon::select_row);
    }
}
