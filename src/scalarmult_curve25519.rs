//! X25519 scalar multiplication.
//!
//! The fixed-base function multiplies the Ed25519 basepoint through the
//! in-crate precomputed table ([`crate::edwards25519`]) and maps the result to
//! its Montgomery u coordinate, which is far faster than a ladder; the scalar
//! is first reduced modulo the group order, as libsodium does. The
//! variable-base function is the RFC 7748 Montgomery ladder over the in-crate
//! field [`crate::fe25519::Fe`] (its four-limb `Fe64` on AArch64); inlining
//! the whole ladder step is what dalek's out-of-line field multiply prevents.

use zeroize::Zeroize;

use crate::constants::{
    CRYPTO_SCALARMULT_CURVE25519_BYTES, CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES,
};
use crate::edwards25519::mul_base;
use crate::fe25519::Fe;
#[cfg(all(target_arch = "aarch64", not(miri)))]
use crate::fe25519::Fe64;

/// Clamps `s` in place into a valid X25519 scalar: clears the low three bits
/// (cofactor), clears the top bit, and sets bit 254 (fixed leading bit).
#[inline]
pub(crate) fn clamp_scalar(s: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES]) {
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
}

fn clamp(
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
) -> [u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES] {
    let mut s = *n;
    clamp_scalar(&mut s);
    s
}

/// `Point::to_montgomery` may stay out of line (it does at opt-level `z`,
/// `s` and `2`), which adds no copy: it only gets `&point`, wiped here, and
/// wipes its own `Z - Y` and inverse. The `zeroize` calls only get `&mut`
/// to the storage they wipe.
pub(crate) fn crypto_scalarmult_curve25519_base(
    q: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
) {
    let mut clamped = clamp(n);
    let mut point = mul_base(&clamped);
    *q = point.to_montgomery();
    clamped.zeroize();
    point.zeroize();
}

/// `shared = X25519(n, p)` and `public = X25519(n, 9)` (the base point),
/// as [`crypto_scalarmult_curve25519`] and
/// [`crypto_scalarmult_curve25519_base`] give them, with one field inversion
/// for both quotients (Montgomery's trick): `1 / (Z_s W_b)` times `W_b` and
/// `Z_s`. The base point's denominator `Z - Y` is never zero (a clamped
/// scalar is not a multiple of the group order), so `public` is right
/// whenever `shared` is not all zero; for a low-order `p`, where `shared`
/// is all zero, `public` is zero too, and callers reject that case.
pub(crate) fn crypto_scalarmult_curve25519_and_base(
    shared: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    public: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
) {
    let mut clamped = clamp(n);
    let mut xz = (Fe::ZERO, Fe::ZERO);
    #[cfg(target_arch = "x86_64")]
    match crate::x86_64::Bmi2::new() {
        Some(bmi2) => ladder_xz_bmi2(bmi2, n, p, &mut xz),
        None => ladder_xz(n, p, &mut xz),
    }
    #[cfg(not(target_arch = "x86_64"))]
    ladder_xz(n, p, &mut xz);
    let (x, z) = &mut xz;
    let mut point = mul_base(&clamped);
    let (mut u, mut w) = point.montgomery_ratio();
    let mut zw = z.mul(&w);
    let mut inv = zw.invert();
    let mut s = x.mul(&w).mul(&inv);
    let mut b = u.mul(z).mul(&inv);
    *shared = s.to_bytes_inline();
    *public = b.to_bytes_inline();

    clamped.zeroize();
    point.zeroize();
    for fe in [x, z, &mut u, &mut w, &mut zw, &mut inv, &mut s, &mut b] {
        fe.zeroize();
    }
}

/// On x86-64 with BMI2 the ladder runs in a copy compiled for `mulx` (see
/// [`crate::x86_64::Bmi2`]); the arithmetic is the same code.
pub(crate) fn crypto_scalarmult_curve25519(
    q: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
) {
    #[cfg(target_arch = "x86_64")]
    if let Some(bmi2) = crate::x86_64::Bmi2::new() {
        return ladder_bmi2(bmi2, q, n, p);
    }
    ladder(q, n, p)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2")]
fn ladder_bmi2_unchecked(
    q: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
) {
    ladder(q, n, p)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2")]
fn ladder_xz_bmi2_unchecked(
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    out: &mut (Fe, Fe),
) {
    ladder_xz(n, p, out)
}

/// [`ladder_xz_bmi2_unchecked`], safe to call with a
/// [`crate::x86_64::Bmi2`] token.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn ladder_xz_bmi2(
    _: crate::x86_64::Bmi2,
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    out: &mut (Fe, Fe),
) {
    // SAFETY: a `Bmi2` token exists only after detection of `bmi2`,
    // the feature the ladder copy is compiled for.
    unsafe { ladder_xz_bmi2_unchecked(n, p, out) }
}

/// [`ladder_bmi2_unchecked`], safe to call with a [`crate::x86_64::Bmi2`]
/// token.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn ladder_bmi2(
    _: crate::x86_64::Bmi2,
    q: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
) {
    // SAFETY: a `Bmi2` token exists only after detection of `bmi2`,
    // the feature the ladder copy is compiled for.
    unsafe { ladder_bmi2_unchecked(q, n, p) }
}

/// The RFC 7748 Montgomery ladder; see [`crypto_scalarmult_curve25519`].
///
/// On AArch64 the ladder runs on the four-limb [`Fe64`] (see
/// `fe64_aarch64.rs`), whose products take a quarter fewer multiplies, and
/// converts the result to [`Fe`] for the inversion and encoding.
///
/// The `zeroize` calls (out of line at opt-level `z` and `s`) only get
/// `&mut` to the storage they wipe.
#[inline(always)]
fn ladder(
    q: &mut [u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
) {
    let mut xz = (Fe::ZERO, Fe::ZERO);
    ladder_xz(n, p, &mut xz);
    let (x, z) = &mut xz;
    let mut zinv = z.invert();
    let mut shared = x.mul(&zinv);
    *q = shared.to_bytes_inline();

    x.zeroize();
    z.zeroize();
    zinv.zeroize();
    shared.zeroize();
}

/// Write the projective result directly into the caller's wipeable storage.
/// An out-of-line ladder returning `(X, Z)` by value can leave a separate
/// return slot behind after the caller wipes its local coordinates.
#[inline(always)]
fn ladder_xz(
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    out: &mut (Fe, Fe),
) {
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        not(miri)
    ))]
    {
        stitched::ladder_xz(n, p, out)
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        not(miri)
    )))]
    {
        ladder_xz_scalar(n, p, out)
    }
}

/// The ladder on the stitched AArch64 step of `fe25519/ladder_aarch64.rs`.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon",
    not(miri)
))]
mod stitched {
    use zeroize::Zeroize;

    use super::{clamp, to_fe};
    use crate::fe25519::{Fe, Fe64, ladder_aarch64 as kernel};

    /// `2p` in radix 2^25.5: limb 0, the odd limbs, the even limbs.
    const TWO_P: [u64; 3] = [(1 << 27) - 38, (1 << 26) - 2, (1 << 27) - 2];

    /// Index into [`TWO_P`] for limb `i`.
    const fn class(i: usize) -> usize {
        if i == 0 { 0 } else { 2 - i % 2 }
    }

    /// The radix-2^25.5 limb `j` of `x1`, from the low lane of its pair at
    /// `W`.
    #[inline(always)]
    fn x1_limb(f: &[u64; kernel::FRAME_WORDS], j: usize) -> u64 {
        f[kernel::W + j] & u64::from(u32::MAX)
    }

    /// Four 64-bit limbs of `x3` (`lane` 0) or `z3` (`lane` 1) from their
    /// five radix-2^51 words at `WP`, whose weighted sum is below `2^256`
    /// (the words may exceed 51 bits). The words are read in place.
    #[inline(always)]
    fn pack51(f: &[u64; kernel::FRAME_WORDS], lane: usize) -> Fe64 {
        let t = |m: usize| u128::from(f[kernel::WP + 2 * m + lane]);
        let w0 = t(0) + (t(1) << 51);
        let w1 = (t(2) << 38) + (w0 >> 64);
        let w2 = (t(3) << 25) + (w1 >> 64);
        let w3 = (t(4) << 12) + (w2 >> 64);
        Fe64([w0 as u64, w1 as u64, w2 as u64, w3 as u64])
    }

    /// Treat the input coordinate as potentially sensitive: the assembly's
    /// only working storage in memory is the frame, wiped once after the loop.
    /// Inlined field operations may also use compiler-managed spill slots.
    pub(super) fn ladder_xz(n: &[u8; 32], p: &[u8; 32], out: &mut (Fe, Fe)) {
        const M26: u64 = (1 << 26) - 1;
        const M25: u64 = (1 << 25) - 1;
        let mut clamped = clamp(n);
        let mut frame = kernel::Frame([0; kernel::FRAME_WORDS]);
        let f = &mut frame.0;
        {
            // RFC 7748: the top bit of the final input byte is ignored.
            let [w0, w1, w2, w3] = Fe64::from_bytes(p).0;
            // (x3, z3) = (x1, 1) as limb pairs: x1's ten radix-2^25.5 limbs
            // in the low lanes, 1 in the high lane of limb 0.
            f[kernel::W] = (w0 & M26) | (1 << 32);
            f[kernel::W + 1] = (w0 >> 26) & M25;
            f[kernel::W + 2] = ((w0 >> 51) | (w1 << 13)) & M26;
            f[kernel::W + 3] = (w1 >> 13) & M25;
            f[kernel::W + 4] = w1 >> 38;
            f[kernel::W + 5] = w2 & M25;
            f[kernel::W + 6] = (w2 >> 25) & M26;
            f[kernel::W + 7] = ((w2 >> 51) | (w3 << 13)) & M25;
            f[kernel::W + 8] = (w3 >> 12) & M26;
            f[kernel::W + 9] = (w3 >> 38) & M25;
        }
        // (x2, z2) = (1, 0), and (x3, z3) as radix-2^51 word pairs.
        f[kernel::X2] = 1;
        for m in 0..5 {
            let word = x1_limb(f, 2 * m) | (x1_limb(f, 2 * m + 1) << 26);
            f[kernel::WP + 2 * m] = word;
        }
        f[kernel::WP + 1] = 1;
        for i in 0..10 {
            let one = u64::from(i == 0);
            // a = x2 + z2 = 1 and b = x2 - z2 + 2p, with the odd limbs
            // doubled in the first copy.
            let ab = one | ((one + TWO_P[class(i)]) << 32);
            f[kernel::ABS + i] = ab;
            f[kernel::ABD + i] = ab << (i % 2);
        }
        f[kernel::ABS + 10] = f[kernel::ABS];
        // Row `k`: the limbs of x1 that limbs `i` of the other factor meet
        // in column `k`, times 19 where the product wraps past limb 9 and
        // times 2 where both limbs are odd (see the generator).
        for k in 0..10 {
            for i in 0..10 {
                let j = (k + 10 - i) % 10;
                let scale =
                    if i > k { 19 } else { 1 } * if i % 2 == 1 && j % 2 == 1 { 2 } else { 1 };
                let term = (x1_limb(f, j) * scale) << (32 * (i % 2));
                f[kernel::TB + 6 * k + i / 2] |= term;
            }
        }
        f[kernel::CONST..kernel::CONST + kernel::CONSTANTS.len()]
            .copy_from_slice(&kernel::CONSTANTS);

        // Every step runs the same instructions; the secret scalar only
        // selects the doubling's input through `mask`. Clamping clears bits
        // 0 to 2, so the last three steps are the doublings below.
        let mut swap = 0u64;
        for t in (3..255).rev() {
            let bit = u64::from((clamped[t >> 3] >> (t & 7)) & 1);
            swap ^= bit;
            kernel::step(&mut frame, 0u64.wrapping_sub(swap));
            swap = bit;
        }
        let f = &frame.0;
        let mut x2 = Fe64(core::array::from_fn(|i| f[kernel::X2 + i]));
        let mut z2 = Fe64(core::array::from_fn(|i| f[kernel::Z2 + i]));
        let mut x3 = pack51(f, 0);
        let mut z3 = pack51(f, 1);
        Fe64::cswap(&mut x2, &mut x3, swap);
        Fe64::cswap(&mut z2, &mut z3, swap);
        for _ in 0..3 {
            let aa = x2.add(&z2).square();
            let bb = x2.sub(&z2).square();
            let e = aa.sub(&bb);
            x2 = aa.mul(&bb);
            z2 = e.mul(&e.mul_121666_add(&bb));
        }
        out.0 = to_fe(x2);
        out.1 = to_fe(z2);

        clamped.zeroize();
        crate::utils::zeroize_u64s(&mut frame.0);
        x2.zeroize();
        z2.zeroize();
        x3.zeroize();
        z3.zeroize();
    }
}

/// Scalar Montgomery ladder, also the projective oracle for the NEON step.
#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        not(miri)
    ))
))]
#[inline(always)]
fn ladder_xz_scalar(
    n: &[u8; CRYPTO_SCALARMULT_CURVE25519_SCALARBYTES],
    p: &[u8; CRYPTO_SCALARMULT_CURVE25519_BYTES],
    out: &mut (Fe, Fe),
) {
    let mut clamped = clamp(n);
    // RFC 7748 requires X25519 implementations to ignore the most significant
    // bit of the final input byte for compatibility with existing point
    // formats; `from_bytes` drops it.
    let x1 = Field::from_bytes(p);

    let mut x2 = Field::ONE;
    let mut z2 = Field::ZERO;
    let mut x3 = x1;
    let mut z3 = Field::ONE;
    let mut swap = 0u64;

    // RFC 7748 section 5 ladder. Every step performs the same operations on
    // the same registers; the secret scalar only selects `cswap` masks.
    // Clamping clears bits 0 to 2 of every scalar, so the last three steps
    // are unrolled below as the doublings they reduce to.
    for t in (3..255).rev() {
        let bit = u64::from((clamped[t >> 3] >> (t & 7)) & 1);
        swap ^= bit;
        Field::cswap(&mut x2, &mut x3, swap);
        Field::cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = x2.add(&z2);
        let b = x2.sub(&z2);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        // Independent products are adjacent, so the out-of-order window
        // holds two or three at a time while each one's carry chain runs.
        let da = d.mul(&a);
        let cb = c.mul(&b);
        let aa = a.square();
        let bb = b.square();
        let sum = da.add(&cb);
        let diff = da.sub(&cb);
        let e = aa.sub(&bb);
        x3 = sum.square();
        let diff2 = diff.square();
        x2 = aa.mul(&bb);
        // z2 = E * (BB + (A + 2) / 4 * E), with (A + 2) / 4 = 121666.
        let bb_e = e.mul_121666_add(&bb);
        z3 = x1.mul(&diff2);
        z2 = e.mul(&bb_e);
    }
    Field::cswap(&mut x2, &mut x3, swap);
    Field::cswap(&mut z2, &mut z3, swap);
    // Steps 2, 1 and 0: with a zero bit a step's `cswap`s are no-ops after
    // the one above, and of its outputs only the doubling `(x2, z2)` is used
    // afterwards; these are that step's own `x2` and `z2` formulas.
    for _ in 0..3 {
        let aa = x2.add(&z2).square();
        let bb = x2.sub(&z2).square();
        let e = aa.sub(&bb);
        x2 = aa.mul(&bb);
        z2 = e.mul(&e.mul_121666_add(&bb));
    }

    out.0 = to_fe(x2);
    out.1 = to_fe(z2);

    clamped.zeroize();
    x2.zeroize();
    z2.zeroize();
    x3.zeroize();
    z3.zeroize();
}

/// The ladder's field: [`Fe64`] on AArch64, [`Fe`] elsewhere.
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[cfg(any(test, not(all(target_endian = "little", target_feature = "neon"))))]
type Field = Fe64;
#[cfg(not(all(target_arch = "aarch64", not(miri))))]
type Field = Fe;

#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline(always)]
fn to_fe(x: Fe64) -> Fe {
    x.to_fe()
}

#[cfg(not(all(target_arch = "aarch64", not(miri))))]
#[inline(always)]
fn to_fe(x: Fe) -> Fe {
    x
}

/// Inputs shared by the X25519 unit tests and the `crypto_core`, `crypto_kx`
/// and `crypto_box` tests.
#[cfg(test)]
pub(crate) mod test_vectors {
    /// The seven `u` encodings whose X25519 output is all zero: libsodium's
    /// `has_small_order` blacklist, in its order (0, 1, the two order-8
    /// points, `p - 1`, `p` and `p + 1`). X25519 ignores bit 255, so each
    /// also stands for the encoding with that bit set.
    pub(crate) const LOW_ORDER_U: [[u8; 32]; 7] = [
        [0; 32],
        {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        field_prime_plus(-1),
        field_prime_plus(0),
        field_prime_plus(1),
    ];

    /// Little-endian `2^255 - 19 + offset` for small `offset`, with bit 255
    /// clear.
    pub(crate) const fn field_prime_plus(offset: i8) -> [u8; 32] {
        let mut bytes = [0xff; 32];
        bytes[0] = (0xed + offset as i16) as u8;
        bytes[31] = 0x7f;
        bytes
    }

    /// [`LOW_ORDER_U`] with bit 255 clear and set: fourteen encodings.
    pub(crate) fn low_order_u_encodings() -> [[u8; 32]; 14] {
        let mut all = [[0u8; 32]; 14];
        for (i, u) in LOW_ORDER_U.iter().enumerate() {
            all[2 * i] = *u;
            all[2 * i + 1] = *u;
            all[2 * i + 1][31] |= 0x80;
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::montgomery::MontgomeryPoint;

    use super::test_vectors::{field_prime_plus, low_order_u_encodings};
    use super::*;
    use crate::utils::test_util::{XorShift64, hex_array as hex};

    fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
        let mut q = [0u8; 32];
        crypto_scalarmult_curve25519(&mut q, k, u);
        q
    }

    /// RFC 7748 section 5.2 vectors, including the non-canonical `u`
    /// (>= p) in the second one.
    #[test]
    fn test_rfc7748_vectors() {
        assert_eq!(
            x25519(
                &hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                &hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
            ),
            hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
        assert_eq!(
            x25519(
                &hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                &hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
            ),
            hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );
    }

    /// RFC 7748 section 5.2 iterated vector (1 and 1,000 iterations) and the
    /// section 6.1 Diffie-Hellman exchange.
    #[test]
    fn test_rfc7748_iterated_and_dh() {
        let base = {
            let mut b = [0u8; 32];
            b[0] = 9;
            b
        };
        let mut k = base;
        let mut u = base;
        // Keep the single-iteration vector and DH exchange under Miri; the
        // 1,000-iteration stress vector runs in the native suite.
        for i in 1..=if cfg!(miri) { 1 } else { 1000 } {
            let r = x25519(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(
                    k,
                    hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
                );
            }
        }
        #[cfg(not(miri))]
        assert_eq!(
            k,
            hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );

        let a = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let a_pub = x25519(&a, &base);
        let b_pub = x25519(&b, &base);
        assert_eq!(
            a_pub,
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            b_pub,
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519(&a, &b_pub), shared);
        assert_eq!(x25519(&b, &a_pub), shared);
        let mut q = [0u8; 32];
        crypto_scalarmult_curve25519_base(&mut q, &a);
        assert_eq!(q, a_pub);
    }

    /// The ladder agrees with `curve25519-dalek` on random inputs and on
    /// encodings around the field boundary: values near `p` and `2^255`,
    /// small values (including the low-order points 0 and 1), and inputs with
    /// the ignored top bit set.
    #[test]
    fn test_matches_dalek_on_random_and_boundary_inputs() {
        let mut rng = XorShift64::new(0x9e37_79b9_7f4a_7c15);
        for i in 0..if cfg!(miri) { 12 } else { 2000 } {
            let k = rng.next_bytes32();
            let mut u = rng.next_bytes32();
            match i % 4 {
                1 => {
                    u = [0xff; 32];
                    u[0] = rng.next_u64() as u8;
                }
                2 => {
                    u = [0; 32];
                    u[0] = (rng.next_u64() as u8) & 0x1f;
                }
                _ => {}
            }
            if i % 3 == 0 {
                u[31] |= 0x80;
            }
            let mut masked = u;
            masked[31] &= 0x7f;
            let expected = MontgomeryPoint(masked).mul_clamped(k).0;
            assert_eq!(x25519(&k, &u), expected, "input {i}");
        }
    }

    /// Every low-order `u` (libsodium's blacklist, with and without bit 255)
    /// multiplies to the all-zero output for any clamped scalar, which is
    /// what `crypto_scalarmult` turns into an error; dalek's ladder agrees.
    #[test]
    fn test_low_order_inputs_yield_zero() {
        let mut rng = XorShift64::new(0x6a09_e667_f3bc_c908);
        let scalars = [[0u8; 32], [0xff; 32], [0x42; 32], rng.next_bytes32()];
        for u in low_order_u_encodings() {
            let mut masked = u;
            masked[31] &= 0x7f;
            for k in scalars {
                assert_eq!(x25519(&k, &u), [0u8; 32], "u {u:02x?}");
                assert_eq!(MontgomeryPoint(masked).mul_clamped(k).0, [0u8; 32]);
            }
        }
    }

    /// The shared-inversion pair equals the separate ladder and base-point
    /// multiplications on random, near-`p` and small `u` and on scalars
    /// with the bits clamping touches set; for a low-order `u` (all-zero
    /// shared secret, which callers reject, including `p` and `p + 1` among
    /// the near-`p` inputs) both outputs are zero.
    #[test]
    fn test_and_base_matches_separate_calls() {
        let mut rng = XorShift64::new(0x3c6e_f372_fe94_f82b);
        for i in 0..if cfg!(miri) { 6 } else { 500 } {
            let mut k = rng.next_bytes32();
            if i % 5 == 0 {
                k = [0xff; 32];
                k[1] = rng.next_u64() as u8;
            }
            let u = match i % 3 {
                0 => rng.next_bytes32(),
                1 => field_prime_plus((rng.next_u64() % 19) as i8 - 1),
                _ => {
                    let mut u = [0u8; 32];
                    u[0] = 2 + (rng.next_u64() as u8) % 32;
                    u
                }
            };
            let (mut shared, mut public, mut base) = ([0u8; 32], [0u8; 32], [0u8; 32]);
            crypto_scalarmult_curve25519_and_base(&mut shared, &mut public, &k, &u);
            crypto_scalarmult_curve25519_base(&mut base, &k);
            assert_eq!(shared, x25519(&k, &u), "shared {i}");
            // `p` and `p + 1` are the low-order 0 and 1.
            let expected = if shared == [0u8; 32] { [0u8; 32] } else { base };
            assert_eq!(public, expected, "public {i}");
        }
        for u in low_order_u_encodings() {
            let (mut shared, mut public) = ([1u8; 32], [1u8; 32]);
            crypto_scalarmult_curve25519_and_base(&mut shared, &mut public, &[0x42; 32], &u);
            assert_eq!((shared, public), ([0u8; 32], [0u8; 32]), "u {u:02x?}");
        }
    }

    /// `p + j` and `2^255 + p + j` decode to the same field element as `j`
    /// (RFC 7748 section 5: the top bit is ignored, the value reduced), so
    /// the four encodings of every `j` in `0..=18` (up to `2^256 - 1`) give
    /// the same output as dalek does for the canonical `j`.
    #[test]
    fn test_noncanonical_u_matches_reduced_u() {
        let mut rng = XorShift64::new(0xbb67_ae85_84ca_a73b);
        for j in 0..=18u8 {
            let mut canonical = [0u8; 32];
            canonical[0] = j;
            let mut canonical_high = canonical;
            canonical_high[31] |= 0x80;
            let unreduced = field_prime_plus(j as i8);
            let mut unreduced_high = unreduced;
            unreduced_high[31] |= 0x80;
            assert_eq!(unreduced_high[31], 0xff);

            let k = rng.next_bytes32();
            let expected = MontgomeryPoint(canonical).mul_clamped(k).0;
            for u in [canonical, canonical_high, unreduced, unreduced_high] {
                assert_eq!(x25519(&k, &u), expected, "j {j}, u {u:02x?}");
            }
        }
    }

    /// The stitched AArch64 ladder computes the same projective `(X, Z)` as
    /// the generic ladder, exactly (not just the same quotient), on random,
    /// boundary and low-order `u` and on scalars whose swap masks change at
    /// every bit, never, and at each single position; a low-order `u` gives
    /// `X = 0` or `Z = 0`, the all-zero output.
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        not(miri)
    ))]
    #[test]
    fn test_stitched_ladder_matches_generic_projective() {
        let mut rng = XorShift64::new(0x510e_527f_ade6_82d1);
        let check = |k: &[u8; 32], u: &[u8; 32]| {
            let mut stitched_xz = (Fe::ZERO, Fe::ZERO);
            let mut scalar_xz = (Fe::ZERO, Fe::ZERO);
            stitched::ladder_xz(k, u, &mut stitched_xz);
            ladder_xz_scalar(k, u, &mut scalar_xz);
            let (x, z) = (stitched_xz.0.to_bytes(), stitched_xz.1.to_bytes());
            assert_eq!(
                (x, z),
                (scalar_xz.0.to_bytes(), scalar_xz.1.to_bytes()),
                "k {k:02x?}, u {u:02x?}"
            );
            (x, z)
        };
        // Below `2^256` with every limb near its maximum, and bit 255 set.
        let mut high = field_prime_plus(-20);
        high[31] = 0xff;
        let us: [[u8; 32]; 56] = core::array::from_fn(|i| match i {
            0 => [0xff; 32],
            1 => high,
            2 => [0xaa; 32],
            3 => [0x55; 32],
            4 => field_prime_plus(-2),
            5..=23 => field_prime_plus(i as i8 - 5),
            _ => rng.next_bytes32(),
        });
        let scalars: [[u8; 32]; 20] = core::array::from_fn(|i| match i {
            0 => [0; 32],
            1 => [0xff; 32],
            2 => [0xaa; 32],
            3 => [0x55; 32],
            _ => rng.next_bytes32(),
        });
        for k in &scalars {
            for u in &us {
                check(k, u);
            }
        }
        for t in 3..255 {
            let mut k = [0u8; 32];
            k[t >> 3] |= 1 << (t & 7);
            check(&k, &us[t % us.len()]);
        }
        for u in low_order_u_encodings() {
            for k in &scalars {
                let (x, z) = check(k, &u);
                assert!(x == [0; 32] || z == [0; 32], "u {u:02x?}");
            }
        }
    }
}
