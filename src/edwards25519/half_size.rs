//! Splits a public scalar into a fraction of two scalars of half its size.
//!
//! Signature verification checks `[k]A + R = [s]B` for scalars of up to 253
//! bits. [`half_size`] finds `u` and `v` of about 128 bits with
//! `u = +-v k (mod 8 L)` and `v` odd. Multiplying the equation by `v` gives
//! `+-[u]A + [v]R = [v s]B`. We split `v s mod L` at bit 128 and use a second
//! table for `[2^128]B`. This roughly halves the number of doublings.
//! (Antipa et al., "Accelerated Verification of ECDSA Signatures", 2005;
//! Pornin, <https://eprint.iacr.org/2020/454>.)
//!
//! The two equations are equivalent for all points on the curve, not only for
//! those in the prime-order subgroup. The group has order `8 L`, so scalars
//! modulo `8 L` are exact for points with a torsion component, too, and
//! multiplying by a `v` that is odd and not a multiple of `L` is a bijection:
//! it maps no point but the neutral element to it. `B` has order `L`, so `v s`
//! may be reduced modulo `L`.
//!
//! `u` and `v` are found by the extended Euclidean algorithm on `8 L` and `k`,
//! stopped halfway. All its row operations keep `u = +-v k (mod 8 L)`. The
//! consecutive coefficients start at `(0, 1)`. Each step replaces `(v_0, v_1)`
//! with `(v_1, v_0 + q v_1)`. Their gcd stays 1, so at least one is odd.
//!
//! A multiple of `L` for `v` would erase the prime-order part of the equation.
//! Consecutive rows satisfy `u_0 v_1 + u_1 v_0 = 8 L`. At the stopping point
//! `u_0 > 8`, so `v_0 <= v_1 < L`. We may also choose the following row, but
//! only if its remainder `u` is nonzero. Then `0 < u < 2^128 < L`, so `L`
//! cannot divide `v`: it would have to divide `u` as well.
//!
//! Variable time; for public scalars only.

use super::scalar::{load, store};

/// `8 L`, the order of the curve.
const CURVE_ORDER: [u64; 4] = {
    let l = super::scalar::L;
    [
        l[0] << 3,
        (l[1] << 3) | (l[0] >> 61),
        (l[2] << 3) | (l[1] >> 61),
        (l[3] << 3) | (l[2] >> 61),
    ]
};

/// `u = v k (mod 8 L)`, or `u = -v k (mod 8 L)` when `negative`, with an odd
/// `v` that is not a multiple of `L`. Both are almost always below `2^130`, but
/// may have any size below `2^256`.
pub(super) struct HalfSize {
    pub(super) u: [u8; 32],
    pub(super) v: [u8; 32],
    pub(super) negative: bool,
}

/// Two consecutive rows `(r, t)` of the Euclidean algorithm, `r = +-t k (mod 8
/// L)`. The signs of `t` alternate, so only its magnitude is kept.
#[derive(Clone, Copy)]
struct Rows {
    r0: [u64; 4],
    r1: [u64; 4],
    t0: [u64; 4],
    t1: [u64; 4],
    /// The sign of row 1; row 0 has the other one.
    negative: bool,
}

/// The number of bits in `x`.
#[inline(always)]
fn bits(x: &[u64; 4]) -> u32 {
    let mut n = 256;
    for word in x.iter().rev() {
        n -= word.leading_zeros();
        if *word != 0 {
            break;
        }
    }
    n
}

/// `x >> n` modulo `2^64`, for `n < 256`.
#[inline(always)]
fn low_word_shr(x: &[u64; 4], n: u32) -> u64 {
    let (word, bit) = ((n / 64) as usize, n % 64);
    let high = if word < 3 { x[word + 1] } else { 0 };
    // Two shifts, as one by 64 is not allowed.
    (x[word] >> bit) | ((high << 1) << (63 - bit))
}

/// `x << n` modulo `2^256`, for `n < 256`.
#[inline(always)]
fn shl(x: &[u64; 4], n: u32) -> [u64; 4] {
    let (word, bit) = ((n / 64) as usize, n % 64);
    core::array::from_fn(|i| {
        let high = if i >= word { x[i - word] << bit } else { 0 };
        let low = if i > word {
            (x[i - word - 1] >> 1) >> (63 - bit)
        } else {
            0
        };
        high | low
    })
}

/// `a x + b y` modulo `2^256`, for `a` and `b` with magnitudes below `2^62`.
#[inline(always)]
fn combine(a: i64, x: &[u64; 4], b: i64, y: &[u64; 4]) -> [u64; 4] {
    let mut carry = 0i128;
    core::array::from_fn(|i| {
        carry += i128::from(a) * i128::from(x[i]) + i128::from(b) * i128::from(y[i]);
        let word = carry as u64;
        carry >>= 64;
        word
    })
}

#[inline(always)]
fn less(a: &[u64; 4], b: &[u64; 4]) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

impl Rows {
    /// One division step, by shifts and subtractions. Requires `r1 != 0`.
    fn divide(&mut self) {
        while !less(&self.r0, &self.r1) {
            let mut shift = bits(&self.r0) - bits(&self.r1);
            let mut multiple = shl(&self.r1, shift);
            if less(&self.r0, &multiple) {
                shift -= 1;
                multiple = shl(&self.r1, shift);
            }
            self.r0 = combine(1, &self.r0, -1, &multiple);
            // At most the next `t`, which is at most `8 L / r1`.
            self.t0 = combine(1, &self.t0, 1, &shl(&self.t1, shift));
        }
        core::mem::swap(&mut self.r0, &mut self.r1);
        core::mem::swap(&mut self.t0, &mut self.t1);
        self.negative = !self.negative;
    }

    /// Use the leading words to take several division steps toward the
    /// `2^128` threshold (Lehmer's algorithm with Collins's condition for
    /// the quotients to be those of the full numbers). Returns whether
    /// there was a step. Requires `r0 >= r1 >= 2^128`.
    #[inline(always)]
    fn divide_leading(&mut self) -> bool {
        let shift = bits(&self.r0) - 64;
        let mut x = low_word_shr(&self.r0, shift);
        let mut y = low_word_shr(&self.r1, shift);
        // `2^128` on the scale of `x` and `y`.
        let stop = if shift < 128 {
            1u64 << (128 - shift)
        } else {
            1
        };

        // In terms of the initial leading words X and Y, x and y are
        // +-(a0 X - b0 Y) and -+(a1 X - b1 Y).
        let (mut a0, mut b0, mut a1, mut b1) = (1u64, 0u64, 0u64, 1u64);
        let mut odd = false;
        while y >= stop {
            let q = x / y;
            let remainder = x % y;
            let a2 = a0 + q * a1;
            // At most `x / y` for the first `x`, so none of this overflows.
            let b2 = b0 + q * b1;
            // An accepted step has b2 <= remainder < y and b2 * y <= the
            // original x, so b2 < 2^32. The scaled full divisor differs
            // from y by at most b1 (a1 <= b1). Since y >= b1 + 2 b2 and
            // shift >= 65, the new full r0 is always greater than 8.
            if remainder < b2 || y - remainder < b1 + b2 {
                break;
            }
            (x, y) = (y, remainder);
            (a0, a1) = (a1, a2);
            (b0, b1) = (b1, b2);
            odd = !odd;
        }
        if b0 == 0 {
            return false;
        }

        let (a0, b0, a1, b1) = (a0 as i64, b0 as i64, a1 as i64, b1 as i64);
        let (r0, r1, t0, t1) = (self.r0, self.r1, self.t0, self.t1);
        if odd {
            self.r0 = combine(-a0, &r0, b0, &r1);
            self.r1 = combine(a1, &r0, -b1, &r1);
        } else {
            self.r0 = combine(a0, &r0, -b0, &r1);
            self.r1 = combine(-a1, &r0, b1, &r1);
        }
        self.t0 = combine(a0, &t0, b0, &t1);
        self.t1 = combine(a1, &t0, b1, &t1);
        self.negative ^= odd;
        true
    }
}

/// See [`HalfSize`]. `k` is any number.
pub(super) fn half_size(k: &[u8; 32]) -> HalfSize {
    let mut rows = Rows {
        r0: CURVE_ORDER,
        r1: load(k),
        t0: [0; 4],
        t1: [1, 0, 0, 0],
        negative: false,
    };
    if less(&rows.r0, &rows.r1) {
        rows.r1 = combine(1, &rows.r1, -1, &rows.r0);
    }
    while (rows.r1[2] | rows.r1[3]) != 0 {
        if !rows.divide_leading() {
            rows.divide();
        }
    }

    // Here r1 < 2^128. Both division methods leave r0 > 8, so t0 <= t1 < L.
    // If t1 is even, t0 and the next t are odd.
    debug_assert!(less(&rows.t1, &super::scalar::L));
    let mut row = (rows.r1, rows.t1, rows.negative);
    if rows.t1[0] & 1 == 0 {
        row = (rows.r0, rows.t0, !rows.negative);
        if rows.r1 != [0; 4] {
            rows.divide();
            // The larger of `u` and `v` decides the number of doublings. The
            // row with `r1 = 0` must not be used: its `t1` is a multiple of
            // `L`.
            if rows.r1 != [0; 4] && bits(&rows.t1) < bits(&row.0) {
                row = (rows.r1, rows.t1, rows.negative);
            }
        }
    }
    let (u, v, negative) = row;
    debug_assert_eq!(v[0] & 1, 1);
    debug_assert!(less(&v, &super::scalar::L) || (u != [0; 4] && less(&u, &super::scalar::L)));
    let mut result = HalfSize {
        u: [0; 32],
        v: [0; 32],
        negative,
    };
    store(&mut result.u, u);
    store(&mut result.v, v);
    result
}

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::XorShift64;

    fn curve_order() -> BigUint {
        ((BigUint::from(1u8) << 252u32) + 27_742_317_777_372_353_535_851_937_790_883_648_493u128)
            * 8u8
    }

    fn to_bytes(x: &BigUint) -> [u8; 32] {
        let mut bytes = x.to_bytes_le();
        bytes.resize(32, 0);
        bytes.try_into().unwrap()
    }

    /// Checks what [`HalfSize`] promises and returns the size of the larger
    /// scalar.
    fn check(k: &BigUint) -> u64 {
        let m = curve_order();
        let HalfSize { u, v, negative } = half_size(&to_bytes(k));
        let u = BigUint::from_bytes_le(&u);
        let v = BigUint::from_bytes_le(&v);
        assert!(v.bit(0), "{k:x}");
        let product = &v * k % &m;
        let expected = if negative {
            (&m - product) % &m
        } else {
            product
        };
        assert_eq!(&u % &m, expected, "{k:x}");
        // `v` is invertible modulo the odd factor of the curve's order.
        assert_ne!(&v % (&m >> 3u32), BigUint::ZERO, "{k:x}");
        u.bits().max(v.bits())
    }

    #[test]
    fn test_curve_order() {
        let mut bytes = [0; 32];
        store(&mut bytes, CURVE_ORDER);
        assert_eq!(BigUint::from_bytes_le(&bytes), curve_order());
    }

    #[test]
    fn test_half_size_random() {
        let mut rng = XorShift64::new(0x4528_21e6_38d0_1377);
        let order = curve_order() >> 3u32;
        let count: u64 = if cfg!(miri) { 8 } else { 20_000 };
        let (mut total, mut max) = (0, 0);
        for _ in 0..count {
            let k = BigUint::from_bytes_le(&rng.next_bytes32());
            // Beyond `L`, the range of the function, as well as below.
            check(&k);
            let size = check(&(k % &order));
            total += size;
            max = max.max(size);
        }
        assert!(
            total < 129 * count,
            "average {}",
            total as f64 / count as f64
        );
        assert!(max < 160, "maximum {max}");
    }

    /// Scalars with few and with very large quotients: small ones, the
    /// neighbors of simple fractions of the orders, and those of powers of 2.
    #[test]
    fn test_half_size_structured() {
        let m = curve_order();
        let limit = BigUint::from(1u8) << 256u32;
        let mut scalars = Vec::new();
        for i in 0..if cfg!(miri) { 4u32 } else { 256 } {
            scalars.push(BigUint::from(i));
            scalars.push(BigUint::from(1u8) << i);
            scalars.push(&m / (i + 1));
            scalars.push((&m >> 3u32) * (i % 8 + 1) / (i / 8 + 1));
            scalars.push(&m / ((BigUint::from(1u8) << i) + 1u8));
            scalars.push(&m - (BigUint::from(1u8) << (i % 255)));
        }
        scalars.push(&limit - 3u8);
        for k in &scalars {
            for offset in 0..3u8 {
                check(&((k + offset) % &limit));
                if *k >= BigUint::from(offset) {
                    check(&(k - offset));
                }
            }
        }
    }

    /// Scalars for which the algorithm ends on `(8, v)` with an even `v`: the
    /// next row is `(0, L)`, the one that must not be used. `check` rejects it.
    #[test]
    fn test_half_size_never_uses_multiple_of_order() {
        let m = curve_order();
        let order = &m >> 3u32;
        // `2 k = 8 L + 8`.
        check(&(&order * 4u8 + 4u8));
        let mut found = 0;
        for i in 1..if cfg!(miri) { 2u32 } else { 2000 } {
            // `v k' = +-1 (mod L)`, so `v (8 k') = +-8 (mod 8 L)`.
            for shift in [1u32, 60, 110, 125] {
                let v = BigUint::from(i) << shift;
                let inverse = v.modpow(&(&order - 2u8), &order);
                for k in [&inverse * 8u8, (&order - &inverse) * 8u8] {
                    check(&k);
                    // Reduced as in a signature, and all lifts of that.
                    for lift in 0..8u8 {
                        let k = &k % &order + &order * lift;
                        check(&k);
                        found += u32::from(&v * &k % &m <= BigUint::from(8u8));
                    }
                }
            }
        }
        assert!(found > 0);
    }

    /// The steps taken from the leading words are those of exact division.
    #[test]
    fn test_divide_leading_matches_division() {
        let mut rng = XorShift64::new(0xbe54_66cf_34e9_0c6c);
        for _ in 0..if cfg!(miri) { 4 } else { 2000 } {
            let mut k = rng.next_bytes32();
            k[31] &= 0x1f;
            let mut fast = Rows {
                r0: CURVE_ORDER,
                r1: load(&k),
                t0: [0; 4],
                t1: [1, 0, 0, 0],
                negative: false,
            };
            let mut exact = fast;
            while (fast.r1[2] | fast.r1[3]) != 0 {
                if !fast.divide_leading() {
                    fast.divide();
                }
                let mut steps = 0;
                while exact.r1 != fast.r1 {
                    assert_ne!(exact.r1, [0; 4], "{k:02x?}");
                    exact.divide();
                    steps += 1;
                    assert!(steps < 64, "{k:02x?}");
                }
                assert_eq!(exact.r0, fast.r0);
                assert_eq!((exact.t0, exact.t1), (fast.t0, fast.t1));
                assert_eq!(exact.negative, fast.negative);
            }
        }
    }
}
