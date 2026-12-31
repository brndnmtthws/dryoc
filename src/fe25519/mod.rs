//! Arithmetic in GF(2^255 - 19), the Curve25519 field.
//!
//! Elements use five radix-2^51 limbs, the representation of dalek's
//! `FieldElement51` and libsodium's `fe51`. On AArch64 the multiply and square
//! are the register-only `asm!` blocks of `fe25519_aarch64`; elsewhere they are
//! the equivalent `u128` schoolbook products of `fe25519_soft`. On AArch64 the
//! X25519 ladder and the basepoint multiplication's additions instead run on
//! the four-limb `Fe64` of `fe64_aarch64`, whose products take fewer
//! multiplies. On AArch64 and on x86-64 with BMI2, inversion uses
//! Bernstein-Yang divsteps (`safegcd`). Every operation is branch-free and its
//! memory access pattern is independent of the values.
//!
//! Exponentiations are generic over [`Power`], so that two square roots of
//! public values can be computed at the same time: on `Fe64` pairs on AArch64,
//! and on x86-64 with AVX-512IFMA and AVX-512VL in the lanes of `lanes_ifma`.

use zeroize::Zeroize;

#[cfg(all(target_arch = "aarch64", not(miri)))]
mod fe25519_aarch64;
#[cfg(all(target_arch = "aarch64", not(miri)))]
use fe25519_aarch64 as backend;
#[cfg(all(target_arch = "aarch64", not(miri)))]
mod fe64_aarch64;
#[cfg(all(target_arch = "aarch64", not(miri)))]
pub(crate) use fe64_aarch64::Fe64;
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) mod avx2;
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) mod ifma;
#[cfg(all(dryoc_edwards_neon, not(miri)))]
pub(crate) mod ladder_aarch64;
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) mod ladder_avx2;
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) mod ladder_x86_64;
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) mod lanes_ifma;

#[cfg(any(not(target_arch = "aarch64"), miri, test))]
mod fe25519_soft;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64", test))]
mod safegcd;
#[cfg(any(not(target_arch = "aarch64"), miri))]
use fe25519_soft as backend;

pub(crate) const MASK51: u64 = (1u64 << 51) - 1;
/// `2 p`, limb by limb: added before a subtraction so no limb underflows.
pub(crate) const TWO_P: [u64; 5] = {
    let m = 2 * MASK51;
    [m - 36, m, m, m, m]
};
/// The curve constant `d = -121665 / 121666`.
pub(crate) const EDWARDS_D: Fe = Fe([
    0x0003_4dca_1359_78a3,
    0x0001_a828_3b15_6ebd,
    0x0005_e7a2_6001_c029,
    0x0007_39c6_63a0_3cbb,
    0x0005_2036_cee2_b6ff,
]);

/// `sqrt(-1) = 2^((p - 1) / 4)`, the nonnegative root.
pub(crate) const SQRT_M1: Fe = Fe([
    0x0006_1b27_4a0e_a0b0,
    0x0000_d5a5_fc8f_189d,
    0x0007_ef5e_9cbd_0c60,
    0x0007_8595_a680_4c9e,
    0x0002_b832_4804_fc1d,
]);

/// `-1`.
const MINUS_ONE: Fe = Fe::ONE.canonical_neg();
/// `-sqrt(-1)`, the other root.
const MINUS_SQRT_M1: Fe = SQRT_M1.canonical_neg();

/// Element of GF(2^255 - 19) as five little-endian radix-2^51 limbs.
///
/// Multiply and square results are weakly reduced (each limb below
/// `2^51 + 2^13`); [`Fe::add`] and [`Fe::sub`] outputs are the limb sums (below
/// `2^53`), so inputs to [`Fe::mul`] and [`Fe::square`] stay below the `2^54`
/// per limb their column sums are sized for. The ladder never adds or
/// subtracts an unreduced value. Every operation is branch-free and touches
/// memory independently of the values.
#[derive(Clone, Copy, Zeroize)]
pub(crate) struct Fe(pub(crate) [u64; 5]);

impl Fe {
    pub(crate) const ONE: Fe = Fe([1, 0, 0, 0, 0]);
    pub(crate) const ZERO: Fe = Fe([0; 5]);

    /// Decodes a little-endian 255-bit value, ignoring the top bit of `b`.
    #[inline(always)]
    pub(crate) fn from_bytes(b: &[u8; 32]) -> Fe {
        let load = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Fe([
            load(0) & MASK51,
            (load(6) >> 3) & MASK51,
            (load(12) >> 6) & MASK51,
            (load(19) >> 1) & MASK51,
            (load(24) >> 12) & MASK51,
        ])
    }

    /// Canonical little-endian encoding of the fully reduced value. For
    /// public values: it may stay out of line (it does at opt-level `z` and
    /// `s`); secret values use [`Fe::to_bytes_inline`].
    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let w = self.canonical_words();
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w[0].to_le_bytes());
        out[8..16].copy_from_slice(&w[1].to_le_bytes());
        out[16..24].copy_from_slice(&w[2].to_le_bytes());
        out[24..32].copy_from_slice(&w[3].to_le_bytes());
        out
    }

    /// [`Fe::to_bytes`], always inlined, for secret values (the X25519
    /// shared secret). Out of line, the ladder passed a copy of the secret
    /// by value and got its encoding back through a stack temporary, and
    /// `copy_from_slice` took each encoded word by reference; here the
    /// words are stored through array chunks instead.
    #[inline(always)]
    pub(crate) fn to_bytes_inline(self) -> [u8; 32] {
        let w = self.canonical_words();
        let mut out = [0u8; 32];
        let (words, _) = out.as_chunks_mut::<8>();
        words[0] = w[0].to_le_bytes();
        words[1] = w[1].to_le_bytes();
        words[2] = w[2].to_le_bytes();
        words[3] = w[3].to_le_bytes();
        out
    }

    /// The fully reduced value as four little-endian 64-bit words.
    #[inline(always)]
    fn canonical_words(self) -> [u64; 4] {
        let mut l = self.reduce().0;
        // `l` is below 2^255 but may still be in [p, 2^255): compute q = 1 in
        // that case by propagating the carry of (l + 19) and subtract q * p
        // by adding 19 * q and dropping bit 255.
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;
        l[0] += 19 * q;
        l[1] += l[0] >> 51;
        l[0] &= MASK51;
        l[2] += l[1] >> 51;
        l[1] &= MASK51;
        l[3] += l[2] >> 51;
        l[2] &= MASK51;
        l[4] += l[3] >> 51;
        l[3] &= MASK51;
        l[4] &= MASK51;
        [
            l[0] | (l[1] << 51),
            (l[1] >> 13) | (l[2] << 38),
            (l[2] >> 26) | (l[3] << 25),
            (l[3] >> 39) | (l[4] << 12),
        ]
    }

    /// Carries every limb once; limbs below 2^64 - 2^59 come out below
    /// `2^51 + 19 * 2^13`.
    #[inline(always)]
    pub(crate) fn reduce(self) -> Fe {
        let l = self.0;
        Fe([
            (l[0] & MASK51) + (l[4] >> 51) * 19,
            (l[1] & MASK51) + (l[0] >> 51),
            (l[2] & MASK51) + (l[1] >> 51),
            (l[3] & MASK51) + (l[2] >> 51),
            (l[4] & MASK51) + (l[3] >> 51),
        ])
    }

    #[inline(always)]
    pub(crate) fn add(&self, b: &Fe) -> Fe {
        let a = self.0;
        let b = b.0;
        Fe([
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ])
    }

    /// `self - b`, adding `2p` limb-wise first so nothing underflows for
    /// reduced `b`; the result (limbs below 2^53) is not reduced, which the
    /// multiply and square bounds allow.
    #[inline(always)]
    pub(crate) fn sub(&self, b: &Fe) -> Fe {
        debug_assert!(b.is_reduced(), "sub needs a reduced subtrahend");
        let a = self.0;
        let b = b.0;
        Fe([
            (a[0] + TWO_P[0]) - b[0],
            (a[1] + TWO_P[1]) - b[1],
            (a[2] + TWO_P[2]) - b[2],
            (a[3] + TWO_P[3]) - b[3],
            (a[4] + TWO_P[4]) - b[4],
        ])
    }

    #[inline(always)]
    pub(crate) fn mul(&self, b: &Fe) -> Fe {
        debug_assert!(self.fits_mul_input() && b.fits_mul_input());
        Fe(backend::mul(&self.0, &b.0))
    }

    #[inline(always)]
    pub(crate) fn square(&self) -> Fe {
        debug_assert!(self.fits_mul_input());
        Fe(backend::square(&self.0))
    }

    /// Multiplies by the curve constant `(A + 2) / 4 = 121666` (the ladder's;
    /// on AArch64 the ladder uses `Fe64`).
    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    #[inline(always)]
    pub(crate) fn mul_121666(&self) -> Fe {
        Fe(backend::mul_121666(&self.0))
    }

    /// `self * 121666 + b`, the ladder's `BB + (A + 2) / 4 * E`.
    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    #[inline(always)]
    pub(crate) fn mul_121666_add(&self, b: &Fe) -> Fe {
        self.mul_121666().add(b)
    }

    /// `self^-1`, and zero for zero, in constant time.
    ///
    /// AArch64 and x86-64 with BMI2 use ten fixed batches of Bernstein-Yang
    /// divsteps (see `safegcd`). The fallback computes `self^(p - 2)` with
    /// the standard 254-squaring, 11-multiply chain.
    pub(crate) fn invert(&self) -> Fe {
        #[cfg(target_arch = "aarch64")]
        {
            safegcd::invert(self)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            if let Some(bmi2) = crate::x86_64::Bmi2::new() {
                return self.invert_bmi2(bmi2);
            }
            self.invert_impl()
        }
    }

    /// `self^(p - 2)`.
    #[cfg(any(not(target_arch = "aarch64"), test))]
    #[inline(always)]
    fn invert_impl(&self) -> Fe {
        let (t19, t3) = pow22501(self);
        t19.pow2k(5).mul(&t3) // 2^255 - 21
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "bmi2")]
    fn invert_bmi2_unchecked(&self) -> Fe {
        safegcd::invert(self)
    }

    /// [`Fe::invert_bmi2_unchecked`], safe to call with a
    /// [`crate::x86_64::Bmi2`] token.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn invert_bmi2(&self, _: crate::x86_64::Bmi2) -> Fe {
        // SAFETY: a `Bmi2` token exists only after detection of
        // `bmi2`, the feature the inversion kernel is compiled for.
        unsafe { self.invert_bmi2_unchecked() }
    }

    /// Square roots of the ratios `u / v` that have one (dalek's
    /// `sqrt_ratio_i`), computed side by side where that is faster.
    ///
    /// Each is `(true, sqrt(u / v))` when `u / v` is a nonzero square,
    /// `(true, 0)` when `u` is zero, `(false, sqrt(i * u / v))` when `u / v`
    /// is a nonsquare and `(false, 0)` when `v` is zero. The root is the
    /// nonnegative one. Selection is by masks, so timing does not depend on
    /// the values. They may still reach memory; this is for public ones.
    ///
    /// On x86-64 with BMI2 the exponentiation runs in a copy compiled for
    /// `mulx`.
    pub(crate) fn sqrt_ratios_i<const N: usize>(ratios: &[(Fe, Fe); N]) -> [(bool, Fe); N] {
        #[cfg(target_arch = "x86_64")]
        if let Some(bmi2) = crate::x86_64::Bmi2::new() {
            return Self::sqrt_ratios_i_bmi2(bmi2, ratios);
        }
        Self::sqrt_ratios_i_impl(ratios)
    }

    #[inline(always)]
    fn sqrt_ratios_i_impl<const N: usize>(ratios: &[(Fe, Fe); N]) -> [(bool, Fe); N] {
        // Accept sum/difference inputs; `neg` needs a reduced operand.
        let ratios = ratios.map(|(u, v)| (u.reduce(), v.reduce()));
        // `u v^3` and `u v^7`.
        let factors = ratios.map(|(u, v)| {
            let v3 = v.square().mul(&v);
            let v7 = v3.square().mul(&v);
            (u.mul(&v3), u.mul(&v7))
        });
        let powers = pow_p58_public(&factors.map(|(_, uv7)| uv7));

        core::array::from_fn(|lane| {
            let (u, v) = &ratios[lane];
            let mut r = factors[lane].0.mul(&powers[lane]);
            let check = v.mul(&r.square()).canonical_words();

            let neg_u = u.neg();
            let correct_sign = u.equal_to_words(&check);
            let flipped_sign = neg_u.equal_to_words(&check);
            let flipped_sign_i = neg_u.mul(&SQRT_M1).equal_to_words(&check);

            let r_prime = r.mul(&SQRT_M1);
            r.conditional_assign(&r_prime, flipped_sign | flipped_sign_i);
            let neg_r = r.neg();
            r.conditional_assign(&neg_r, 0u64.wrapping_sub(u64::from(r.is_negative())));

            ((correct_sign | flipped_sign) != 0, r)
        })
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "bmi2")]
    fn sqrt_ratios_i_bmi2_unchecked<const N: usize>(ratios: &[(Fe, Fe); N]) -> [(bool, Fe); N] {
        Self::sqrt_ratios_i_impl(ratios)
    }

    /// [`Fe::sqrt_ratios_i_bmi2_unchecked`], safe to call with a
    /// [`crate::x86_64::Bmi2`] token.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn sqrt_ratios_i_bmi2<const N: usize>(
        _: crate::x86_64::Bmi2,
        ratios: &[(Fe, Fe); N],
    ) -> [(bool, Fe); N] {
        // SAFETY: a `Bmi2` token exists only after detection of
        // `bmi2`, the feature the exponentiation copy is compiled for.
        unsafe { Self::sqrt_ratios_i_bmi2_unchecked(ratios) }
    }

    /// Square root of `self`, or of `2 * self` when `self` is a nonsquare (2 is
    /// one too, so exactly one of them exists for a nonzero `self`), with a
    /// mask that is all ones in the first case and zero in the second. Zero
    /// is a square with root zero. Either root may be returned.
    ///
    /// Selection is by masks, so timing does not depend on the value.
    #[inline(always)]
    pub(crate) fn sqrt_or_sqrt_double(&self) -> (u64, Fe) {
        // With `e = self^((p - 5) / 8)`, `(self e)^2 = chi self` for the
        // fourth root of unity `chi = self^((p - 1) / 4)`.
        let e = pow_p58(self);
        let root = self.mul(&e);
        let chi = root.mul(&e).canonical_words();
        let is_minus_one = MINUS_ONE.equal_to_words(&chi);
        let is_i = SQRT_M1.equal_to_words(&chi);
        let is_minus_i = MINUS_SQRT_M1.equal_to_words(&chi);

        // `i^2 = -1`, `(i - 1)^2 = -2i` and `(i + 1)^2 = 2i` turn `chi` into
        // 1, 2 and 2.
        let mut factor = Fe::ONE;
        factor.conditional_assign(&SQRT_M1, is_minus_one);
        factor.conditional_assign(&SQRT_M1.add(&MINUS_ONE), is_i);
        factor.conditional_assign(&SQRT_M1.add(&Fe::ONE), is_minus_i);
        (!(is_i | is_minus_i), root.mul(&factor))
    }

    /// All ones when `self` is the fourth power of a nonzero element, that is
    /// when `self^((p - 1) / 4) = 1`, and zero otherwise.
    #[inline(always)]
    pub(crate) fn is_nonzero_fourth_power(&self) -> u64 {
        pow_p58(self).square().mul(self).equal(&Fe::ONE)
    }

    /// All ones when both hold the same field element and zero otherwise, in
    /// constant time.
    #[inline(always)]
    pub(crate) fn equal(&self, other: &Fe) -> u64 {
        self.equal_to_words(&other.canonical_words())
    }

    /// All-ones on equality with an already canonical field element. Combine
    /// differences across every word before the one test of the total.
    #[inline(always)]
    fn equal_to_words(&self, other: &[u64; 4]) -> u64 {
        let [a, b, c, d] = self.canonical_words();
        let diff = (a ^ other[0]) | (b ^ other[1]) | (c ^ other[2]) | (d ^ other[3]);
        crate::constant_time::ct_eq_u64(diff, 0)
    }

    /// Whether every limb is below 2^54, the multiply and square input bound.
    fn fits_mul_input(&self) -> bool {
        self.0.iter().all(|&l| l < 1 << 54)
    }

    /// Whether every limb is below 2^52, the bound that makes the `2p` bias in
    /// [`Fe::sub`] sufficient (weakly reduced values are far below it).
    fn is_reduced(&self) -> bool {
        self.0.iter().all(|&l| l < 1 << 52)
    }

    /// `-self` for reduced `self`, as `2p - self` limb-wise (limbs below 2^52,
    /// valid as a multiply or add input).
    #[inline(always)]
    pub(crate) fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    /// `-self` for a nonzero constant with limbs below `2^51`, whose lowest
    /// limb is at most `2^51 - 19`, as `p - self` limb-wise: canonical, with
    /// limbs below `2^51`. Anything else fails to compile.
    pub(crate) const fn canonical_neg(&self) -> Fe {
        let l = self.0;
        Fe([
            MASK51 - 18 - l[0],
            MASK51 - l[1],
            MASK51 - l[2],
            MASK51 - l[3],
            MASK51 - l[4],
        ])
    }

    /// Replaces `self` with `other` when `mask` is all ones and leaves it when
    /// `mask` is zero, with the same operations either way.
    ///
    /// Spelled out: a `zip` over `other.0` copies the (secret) limbs into an
    /// iterator, and at opt-level `z` the iterator's `next` is out of line,
    /// which puts that copy and both operands in memory.
    #[inline(always)]
    pub(crate) fn conditional_assign(&mut self, other: &Fe, mask: u64) {
        let [x0, x1, x2, x3, x4] = &mut self.0;
        let [y0, y1, y2, y3, y4] = &other.0;
        *x0 ^= mask & (*x0 ^ y0);
        *x1 ^= mask & (*x1 ^ y1);
        *x2 ^= mask & (*x2 ^ y2);
        *x3 ^= mask & (*x3 ^ y3);
        *x4 ^= mask & (*x4 ^ y4);
    }

    /// Whether the canonical encoding is odd (the Ed25519 sign bit). Only
    /// used on public values (compressed and decompressed points), so it may
    /// stay out of line, as it does at opt-level `z`.
    pub(crate) fn is_negative(&self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }

    /// Swaps `a` and `b` when `swap` is 1 and leaves them when it is 0, using
    /// the same loads, stores and masks either way. At opt-level `z` the
    /// `zip` constructor is out of line, which adds no copy: it only gets
    /// pointers to the ladder's `x2`/`z2`/`x3`/`z3`, which the ladder wipes.
    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    #[inline(always)]
    pub(crate) fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
        let mask = 0u64.wrapping_sub(swap);
        for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
            let t = mask & (*x ^ *y);
            *x ^= t;
            *y ^= t;
        }
    }
}

/// The operations of the exponentiations, on one element or on several at
/// once.
trait Power: Copy {
    fn mul(&self, b: &Self) -> Self;
    fn square(&self) -> Self;
    /// [`Power::square`] of a multiply or square output.
    fn square_chain(&self) -> Self;

    /// `self^(2^k)` for a multiply or square output.
    #[inline(always)]
    fn pow2k(&self, k: u32) -> Self {
        let mut r = *self;
        for _ in 0..k {
            r = r.square_chain();
        }
        r
    }
}

impl Power for Fe {
    #[inline(always)]
    fn mul(&self, b: &Fe) -> Fe {
        Fe::mul(self, b)
    }

    #[inline(always)]
    fn square(&self) -> Fe {
        Fe::square(self)
    }

    /// Both backends reduce with two parallel carry passes, which shortens the
    /// critical path of a chain of squarings but needs a bounded input. Chain
    /// inputs are always multiply or square outputs (limbs below `2^51 +
    /// 2^13`), and each backend's output satisfies its own input bound again:
    /// `fe25519_soft::square_chain` takes limbs below `2^51 + 2^13` and
    /// returns limbs below `2^51 + 2^12`; `fe25519_aarch64::square_chain`
    /// takes limbs below `2^52` and returns limbs below `2^51 + 2^16`.
    #[inline(always)]
    fn square_chain(&self) -> Fe {
        Fe(backend::square_chain(&self.0))
    }
}

/// Slower than [`Fe`] for a single chain, whose length its longer carry chains
/// add to, but faster for several, which fill the multipliers.
#[cfg(all(target_arch = "aarch64", not(miri)))]
impl Power for Fe64 {
    #[inline(always)]
    fn mul(&self, b: &Fe64) -> Fe64 {
        Fe64::mul(self, b)
    }

    #[inline(always)]
    fn square(&self) -> Fe64 {
        Fe64::square(self)
    }

    #[inline(always)]
    fn square_chain(&self) -> Fe64 {
        Fe64::square(self)
    }
}

/// Independent elements. For public values, as the arrays may stay in memory.
#[cfg(all(target_arch = "aarch64", not(miri)))]
impl<T: Power, const N: usize> Power for [T; N] {
    #[inline(always)]
    fn mul(&self, b: &Self) -> Self {
        core::array::from_fn(|lane| self[lane].mul(&b[lane]))
    }

    #[inline(always)]
    fn square(&self) -> Self {
        core::array::from_fn(|lane| self[lane].square())
    }

    #[inline(always)]
    fn square_chain(&self) -> Self {
        core::array::from_fn(|lane| self[lane].square_chain())
    }
}

/// `(x^(2^250 - 1), x^11)`, the prefix of the inversion exponentiation (and of
/// `x^((p - 5) / 8)`).
#[inline(always)]
fn pow22501<T: Power>(x: &T) -> (T, T) {
    let t0 = x.square(); // 2
    let t1 = t0.square().square(); // 8
    let t2 = x.mul(&t1); // 9
    let t3 = t0.mul(&t2); // 11
    let t4 = t3.square(); // 22
    let t5 = t2.mul(&t4); // 2^5 - 1
    let t6 = t5.pow2k(5).mul(&t5); // 2^10 - 1
    let t7 = t6.pow2k(10).mul(&t6); // 2^20 - 1
    let t8 = t7.pow2k(20).mul(&t7); // 2^40 - 1
    let t9 = t8.pow2k(10).mul(&t6); // 2^50 - 1
    let t10 = t9.pow2k(50).mul(&t9); // 2^100 - 1
    let t11 = t10.pow2k(100).mul(&t10); // 2^200 - 1
    (t11.pow2k(50).mul(&t9), t3) // 2^250 - 1
}

/// `x^((p - 5) / 8) = x^(2^252 - 3)`.
#[inline(always)]
fn pow_p58<T: Power>(x: &T) -> T {
    let (t19, _) = pow22501(x);
    t19.pow2k(2).mul(x)
}

/// [`pow_p58`] of independent public values with multiply or square outputs'
/// limbs.
///
/// A chain of squarings waits for its own results most of the time, which
/// leaves room for more chains: on AArch64 in the multipliers, and in the
/// other lanes of AVX-512IFMA's vectors. Elsewhere there are too few registers
/// for two chains, and they run one after the other.
#[inline(always)]
fn pow_p58_public<const N: usize>(x: &[Fe; N]) -> [Fe; N] {
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    if N > 1 {
        return pow_p58(&x.map(|fe| Fe64::from_bytes(&fe.to_bytes()))).map(Fe64::to_fe);
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if N > 1
        && let Some(ifma) = crate::x86_64::Avx512IfmaVl::new()
    {
        return lanes_ifma::pow_p58(ifma, x);
    }
    core::array::from_fn(|lane| pow_p58(&x[lane]))
}

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::{XorShift64, hex_array as hex};

    fn sqrt_ratio_i(u: Fe, v: Fe) -> (bool, Fe) {
        let [root] = Fe::sqrt_ratios_i(&[(u, v)]);
        root
    }

    /// The field prime `2^255 - 19`.
    pub(super) fn prime() -> BigUint {
        (BigUint::from(1u8) << 255) - 19u8
    }

    /// The integer the (possibly unreduced) limbs represent.
    pub(super) fn limbs_to_int(limbs: &[u64; 5]) -> BigUint {
        limbs
            .iter()
            .rev()
            .fold(BigUint::ZERO, |acc, &l| (acc << 51) + l)
    }

    /// Canonical little-endian encoding of `v mod p`.
    pub(super) fn encode(v: &BigUint) -> [u8; 32] {
        let bytes = (v % prime()).to_bytes_le();
        let mut out = [0u8; 32];
        out[..bytes.len()].copy_from_slice(&bytes);
        out
    }

    fn int(fe: &Fe) -> BigUint {
        limbs_to_int(&fe.0)
    }

    fn bytes_to_int(bytes: &[u8; 32]) -> BigUint {
        BigUint::from_bytes_le(bytes)
    }

    /// Structured operands: 0, 1, 2, p - 1, p, p + 1, 2^255 - 1 and limb
    /// vectors at the reduced (2^51), sub-bias (2^52) and multiply-input
    /// (2^54) bounds.
    fn edge_operands() -> Vec<Fe> {
        let p_minus_1 = hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let mut two = [0u8; 32];
        two[0] = 2;
        vec![
            Fe::ZERO,
            Fe::ONE,
            Fe::from_bytes(&two),
            Fe::from_bytes(&p_minus_1),
            Fe([MASK51 - 18, MASK51, MASK51, MASK51, MASK51]),
            Fe([MASK51 - 17, MASK51, MASK51, MASK51, MASK51]),
            Fe([MASK51; 5]),
            Fe([
                (1 << 52) - 19 - 1,
                (1 << 52) - 1,
                (1 << 52) - 1,
                (1 << 52) - 1,
                (1 << 52) - 1,
            ]),
            Fe([(1 << 54) - 1; 5]),
            Fe([(1 << 54) - 1, 0, 0, 0, (1 << 54) - 1]),
            Fe([0, 0, 0, 0, (1 << 54) - 1]),
            Fe([0, (1 << 54) - 1, 0, 0, 0]),
        ]
    }

    /// Multiply, square, multiply-by-121666, add, subtract, negate, `pow2k`
    /// and invert equal the big-integer results modulo `p` on structured edge
    /// operands and random limb vectors at the 2^51 and 2^54 bounds, `square`
    /// equals `mul` of an element with itself, and `0^-1 = 0`.
    #[test]
    fn test_field_ops_against_bigint() {
        let p = prime();
        let mut rng = XorShift64::new(0x9b05_688c_2b3e_6c1f);
        let mut operands = edge_operands();
        for i in 0..if cfg!(miri) { 4 } else { 96 } {
            let mask = (1u64 << if i % 2 == 0 { 54 } else { 51 }) - 1;
            operands.push(Fe(core::array::from_fn(|_| rng.next_u64() & mask)));
            operands.push(Fe::from_bytes(&rng.next_bytes32()));
        }
        // Subtrahends must be reduced; production only ever subtracts
        // multiply outputs and decoded bytes (limbs below 2^51 + 2^13).
        let weakly_reduced = |fe: &Fe| fe.0.iter().all(|&l| l < (1 << 51) + (1 << 13));
        let reduced: Vec<Fe> = operands.iter().copied().filter(weakly_reduced).collect();

        #[cfg(not(all(target_arch = "aarch64", not(miri))))]
        let m121666 = BigUint::from(121666u32);
        for (i, a) in operands.iter().enumerate() {
            let ia = int(a);
            let square = a.square();
            assert_eq!(square.to_bytes(), encode(&(&ia * &ia)), "square {i}");
            assert_eq!(square.to_bytes(), a.mul(a).to_bytes(), "square vs mul {i}");
            #[cfg(not(all(target_arch = "aarch64", not(miri))))]
            assert_eq!(
                a.mul_121666().to_bytes(),
                encode(&(&ia * &m121666)),
                "mul_121666 {i}"
            );
            // `pow2k` chains `square_chain`, which takes multiply outputs.
            let ia2 = &ia * &ia;
            for k in [1u32, 5, 50] {
                let exponent = BigUint::from(1u8) << k;
                assert_eq!(
                    square.pow2k(k).to_bytes(),
                    encode(&ia2.modpow(&exponent, &p)),
                    "pow2k {i} {k}"
                );
            }
            let inverse = if ia.clone() % &p == BigUint::ZERO {
                BigUint::ZERO
            } else {
                ia.modpow(&(&p - 2u8), &p)
            };
            assert_eq!(a.invert().to_bytes(), encode(&inverse), "invert {i}");

            for (j, b) in operands.iter().enumerate().step_by(7) {
                let ib = int(b);
                assert_eq!(a.mul(b).to_bytes(), encode(&(&ia * &ib)), "mul {i} {j}");
                assert_eq!(a.add(b).to_bytes(), encode(&(&ia + &ib)), "add {i} {j}");
            }
            for (j, b) in reduced.iter().enumerate() {
                let ib = int(b);
                // a - b = a + (p - b mod p).
                let minus_b = &p - (&ib % &p);
                assert_eq!(
                    a.sub(b).to_bytes(),
                    encode(&(&ia + &minus_b)),
                    "sub {i} {j}"
                );
                assert_eq!(b.neg().to_bytes(), encode(&minus_b), "neg {j}");
            }
        }
        assert_eq!(Fe::ZERO.invert().to_bytes(), [0u8; 32]);
        assert_eq!(
            Fe([MASK51 - 18, MASK51, MASK51, MASK51, MASK51])
                .invert()
                .to_bytes(),
            [0u8; 32],
            "p^-1 = 0^-1 = 0"
        );
    }

    /// Decoding reads exactly the low 255 bits and encoding fully reduces:
    /// `p - 1`, `p`, `p + 1` and `2^255 - 1`, each with bit 255 clear and
    /// set, decode to the integer below bit 255 and encode to that integer
    /// modulo `p`; unreduced limb vectors of the same values encode the same
    /// way.
    #[test]
    fn test_canonical_encoding_at_field_boundary() {
        let p = prime();
        for (low_byte, reduced) in [
            (0xecu8, &p - 1u8),
            (0xed, BigUint::ZERO),
            (0xee, BigUint::from(1u8)),
            (0xff, BigUint::from(18u8)),
        ] {
            let mut encoding = [0xff; 32];
            encoding[0] = low_byte;
            encoding[31] = 0x7f;
            let mut high_bit = encoding;
            high_bit[31] = 0xff;
            let value = bytes_to_int(&encoding);
            assert_eq!(&value % &p, reduced);
            for bytes in [encoding, high_bit] {
                let fe = Fe::from_bytes(&bytes);
                assert_eq!(int(&fe), value, "from_bytes {bytes:02x?}");
                assert!(fe.is_reduced());
                assert_eq!(fe.to_bytes(), encode(&value), "to_bytes {bytes:02x?}");
                assert_eq!(Fe::from_bytes(&fe.to_bytes()).to_bytes(), fe.to_bytes());
            }
        }

        // Unreduced representations: 2p, 2p + 1, 2^255 - 1 as all-ones limbs,
        // and limbs at the multiply-input bound.
        let two_p = Fe([
            (1 << 52) - 38,
            (1 << 52) - 2,
            (1 << 52) - 2,
            (1 << 52) - 2,
            (1 << 52) - 2,
        ]);
        assert_eq!(int(&two_p), &p * 2u8);
        let mut two_p_plus_1 = two_p;
        two_p_plus_1.0[0] += 1;
        for fe in [
            two_p,
            two_p_plus_1,
            Fe([MASK51; 5]),
            Fe([(1 << 54) - 1; 5]),
            Fe([0, 0, 0, 0, (1 << 54) - 1]),
        ] {
            assert_eq!(fe.to_bytes(), encode(&int(&fe)), "{:x?}", fe.0);
        }
    }

    /// `sqrt_ratio_i` returns exactly what its contract says for every
    /// small `u / v` (including zero `u` and zero `v`), random ratios and
    /// ratios built to be squares or non-squares: the flag is Euler's
    /// criterion, the root is the unique nonnegative (even) `r` with
    /// `v r^2 = u` or, for a non-square, `v r^2 = i u`.
    #[test]
    fn test_sqrt_ratio_against_bigint() {
        let p = prime();
        let i = int(&SQRT_M1);
        assert_eq!(BigUint::from(2u8).modpow(&((&p - 1u8) >> 2), &p), i);
        let euler = (&p - 1u8) >> 1;

        let mut rng = XorShift64::new(0x1f83_d9ab_5be0_cd19);
        let mut cases: Vec<(Fe, Fe)> = Vec::new();
        let small_max = if cfg!(miri) { 2 } else { 12 };
        for u in 0..=small_max {
            for v in 0..=small_max {
                cases.push((Fe([u, 0, 0, 0, 0]), Fe([v, 0, 0, 0, 0])));
            }
        }
        for _ in 0..if cfg!(miri) { 2 } else { 32 } {
            let u = Fe::from_bytes(&rng.next_bytes32());
            let v = Fe::from_bytes(&rng.next_bytes32());
            cases.push((u, v));
            // v r^2 / v = r^2 is a square; i r^2 is not, as i is a non-square
            // (p = 5 mod 8).
            let r = Fe::from_bytes(&rng.next_bytes32());
            let vr2 = v.mul(&r.square());
            cases.push((vr2, v));
            cases.push((vr2.mul(&SQRT_M1), v));
            // Sum/difference inputs, as decompression passes them.
            cases.push((
                u.square().sub(&Fe::ONE),
                u.square().mul(&EDWARDS_D).add(&Fe::ONE),
            ));
        }

        for (u, v) in cases {
            let (iu, iv) = (int(&u) % &p, int(&v) % &p);
            let (is_square, r) = sqrt_ratio_i(u, v);
            let ir = int(&r) % &p;
            assert!(r.is_reduced());
            // A zero numerator is a square with root zero even when `v` is
            // zero too (dalek's `sqrt_ratio_i` order of precedence).
            if iu == BigUint::ZERO {
                assert!(is_square, "u = 0: {:x?}", v.0);
                assert_eq!(ir, BigUint::ZERO, "u = 0: {:x?}", v.0);
                continue;
            }
            if iv == BigUint::ZERO {
                assert!(!is_square, "v = 0: {:x?}", u.0);
                assert_eq!(ir, BigUint::ZERO, "v = 0: {:x?}", u.0);
                continue;
            }
            let ratio = &iu * iv.modpow(&(&p - 2u8), &p) % &p;
            let expected_square = ratio.modpow(&euler, &p) == BigUint::from(1u8);
            assert_eq!(is_square, expected_square, "{:x?} / {:x?}", u.0, v.0);
            assert!(!r.is_negative(), "{:x?} / {:x?}", u.0, v.0);
            assert_eq!(r.to_bytes()[0] & 1, 0);
            let r2 = &ir * &ir % &p;
            let target = if is_square { ratio } else { &ratio * &i % &p };
            assert_eq!(r2, target, "{:x?} / {:x?}", u.0, v.0);
        }
    }

    /// `sqrt_or_sqrt_double`, `is_nonzero_fourth_power` and `equal` agree with
    /// their definitions, on small values, random ones, and fourth powers
    /// times each fourth root of unity, 2 and `i`-multiples of 2.
    #[test]
    fn test_square_and_fourth_power_checks_against_bigint() {
        let p = prime();
        let one = BigUint::from(1u8);
        let mut rng = XorShift64::new(0x5be0_cd19_1f83_d9ab);
        let mut cases: Vec<Fe> = edge_operands()
            .into_iter()
            .filter(Fe::fits_mul_input)
            .collect();
        cases.extend((0..if cfg!(miri) { 3 } else { 40 }).map(|n| Fe([n, 0, 0, 0, 0])));
        for _ in 0..if cfg!(miri) { 1 } else { 32 } {
            let random = Fe::from_bytes(&rng.next_bytes32());
            let fourth = random.square().square();
            let double = fourth.add(&fourth);
            cases.push(random);
            for unit in [Fe::ONE, MINUS_ONE, SQRT_M1, MINUS_SQRT_M1] {
                cases.push(fourth.mul(&unit));
                cases.push(double.mul(&unit));
            }
        }

        let (mut squares, mut fourths) = (0, 0);
        for a in &cases {
            let ia = int(a) % &p;
            let zero = ia == BigUint::ZERO;
            let square = zero || ia.modpow(&((&p - 1u8) >> 1), &p) == one;
            let fourth = ia.modpow(&((&p - 1u8) >> 2), &p) == one;
            let mask = |condition: bool| if condition { u64::MAX } else { 0 };

            let (is_square, root) = a.sqrt_or_sqrt_double();
            assert_eq!(is_square, mask(square), "{:x?}", a.0);
            let target = if square { ia.clone() } else { (&ia << 1) % &p };
            assert!(root.is_reduced());
            assert_eq!(int(&root).modpow(&2u8.into(), &p), target, "{:x?}", a.0);

            assert_eq!(a.is_nonzero_fourth_power(), mask(fourth), "{:x?}", a.0);
            assert_eq!(a.equal(&Fe::ZERO), mask(zero), "{:x?}", a.0);
            assert_eq!(a.equal(&Fe::from_bytes(&a.to_bytes())), u64::MAX);
            assert_eq!(a.equal(&a.add(&Fe::ONE)), 0, "{:x?}", a.0);
            squares += usize::from(square);
            fourths += usize::from(fourth);
        }
        assert!(0 < fourths && fourths < squares && squares < cases.len());
    }

    /// The register-only operations agree with the portable u128 versions,
    /// and their outputs are weakly reduced (every limb below 2^51 + 2^13,
    /// so they are valid inputs to the next operation), on random operands
    /// at the top of the allowed input range (limbs up to 2^54), on reduced
    /// ones, and on structured edge values.
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    #[test]
    fn test_asm_operations_match_portable() {
        const WEAK_BOUND: u64 = (1 << 51) + (1 << 13);
        const CHAIN_BOUND: u64 = (1 << 51) + (1 << 16);

        let mut rng = crate::utils::test_util::XorShift64::new(0x2545_f491_4f6c_dd1d);
        let mut operands: Vec<(Fe, Fe)> = (0..5000)
            .map(|i| {
                let bits = if i % 2 == 0 { 54 } else { 51 };
                let mask = (1u64 << bits) - 1;
                let mut limbs = || Fe(core::array::from_fn(|_| rng.next_u64() & mask));
                (limbs(), limbs())
            })
            .collect();
        // Zero, one, p - 1, 2^255 - 1 (p + 18), p itself, 2p - 1 and all
        // limbs at their maxima, against one another.
        let p_minus_1 = Fe::from_bytes(&hex(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ));
        let edges = [
            Fe::ZERO,
            Fe::ONE,
            p_minus_1,
            Fe([MASK51; 5]),
            Fe([MASK51 - 18, MASK51, MASK51, MASK51, MASK51]),
            Fe([
                (1 << 52) - 19 - 1,
                (1 << 52) - 1,
                (1 << 52) - 1,
                (1 << 52) - 1,
                (1 << 52) - 1,
            ]),
            Fe([(1 << 54) - 1; 5]),
            Fe([(1 << 54) - 1, 0, 0, 0, (1 << 54) - 1]),
            Fe([0, 0, 0, 0, (1 << 54) - 1]),
        ];
        operands.extend(
            edges
                .iter()
                .flat_map(|a| edges.iter().map(move |b| (*a, *b))),
        );

        let weakly_reduced = |v: &Fe| v.0.iter().all(|&l| l < WEAK_BOUND);
        let chain_reduced = |v: &Fe| v.0.iter().all(|&l| l < CHAIN_BOUND);
        for (i, (a, b)) in operands.iter().enumerate() {
            let product = a.mul(b);
            assert_eq!(
                product.to_bytes(),
                Fe(fe25519_soft::mul(&a.0, &b.0)).to_bytes(),
                "mul {i}"
            );
            assert!(weakly_reduced(&product), "mul {i} bound: {:x?}", product.0);

            let square = a.square();
            assert_eq!(
                square.to_bytes(),
                Fe(fe25519_soft::square(&a.0)).to_bytes(),
                "square {i}"
            );
            assert!(weakly_reduced(&square), "square {i} bound: {:x?}", square.0);

            // `square_chain` takes reduced inputs (the asm form limbs below
            // 2^52, the portable form below 2^51 + 2^13); feed both the
            // weakly reduced square, as the exponentiation chains do. The asm
            // output bound is 2^51 + 2^16 (the portable one, checked in
            // `fe25519_soft::tests`, is 2^51 + 2^12); both are valid inputs
            // to their own backend again.
            let chained = square.square_chain();
            assert_eq!(
                chained.to_bytes(),
                Fe(fe25519_soft::square_chain(&square.0)).to_bytes(),
                "square_chain {i}"
            );
            assert!(
                chain_reduced(&chained),
                "square_chain {i} bound: {:x?}",
                chained.0
            );
        }

        // A long dependent chain, as in the inversion: 254 chained squarings
        // stay within the chain bound and agree with the portable squarings.
        // The seed is a square output, as every chain input is (the portable
        // form does not accept the wider `add` outputs).
        let mut asm = p_minus_1.add(&Fe([MASK51; 5])).square();
        let mut soft = asm.0;
        for k in 0..254 {
            asm = asm.square_chain();
            soft = fe25519_soft::square_chain(&soft);
            assert!(chain_reduced(&asm), "chain {k} bound: {:x?}", asm.0);
            assert_eq!(asm.to_bytes(), Fe(soft).to_bytes(), "chain {k}");
        }
    }

    /// `d` and `sqrt(-1)` are the values they claim to be, and the square
    /// root finds roots exactly when they exist.
    #[test]
    fn test_constants_and_sqrt_ratio() {
        let m121666 = Fe([121666, 0, 0, 0, 0]);
        let m121665 = Fe([121665, 0, 0, 0, 0]);
        assert_eq!(EDWARDS_D.mul(&m121666).to_bytes(), m121665.neg().to_bytes());
        assert_eq!(SQRT_M1.square().to_bytes(), Fe::ONE.neg().to_bytes());
        assert!(!SQRT_M1.is_negative());
        assert_eq!(MINUS_ONE.to_bytes(), Fe::ONE.neg().to_bytes());
        assert_eq!(MINUS_SQRT_M1.to_bytes(), SQRT_M1.neg().to_bytes());

        // 4 / 1 has root 2; 2 is a nonsquare mod p (p = 5 mod 8).
        let four = Fe([4, 0, 0, 0, 0]);
        let two = Fe([2, 0, 0, 0, 0]);
        let (ok, r) = sqrt_ratio_i(four, Fe::ONE);
        assert!(ok);
        assert_eq!(r.to_bytes(), two.to_bytes());
        let (ok, r) = sqrt_ratio_i(two, Fe::ONE);
        assert!(!ok);
        // The returned value is sqrt(i * 2).
        assert_eq!(r.square().to_bytes(), two.mul(&SQRT_M1).to_bytes());
        // 9 / 4 has root 3/2 = 3 * 2^-1.
        let nine = Fe([9, 0, 0, 0, 0]);
        let (ok, r) = sqrt_ratio_i(nine, four);
        assert!(ok);
        assert_eq!(r.square().mul(&four).to_bytes(), nine.to_bytes());
        // u = 0 is a square with root 0; v = 0 is rejected.
        let (ok, r) = sqrt_ratio_i(Fe::ZERO, four);
        assert!(ok);
        assert_eq!(r.to_bytes(), Fe::ZERO.to_bytes());
        let (ok, _) = sqrt_ratio_i(four, Fe::ZERO);
        assert!(!ok);
    }
}
