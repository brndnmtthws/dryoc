//! Arithmetic modulo the order of the Ed25519 basepoint.
//!
//! The order is `L = 2^252 + C` with `C < 2^125`, so `2^252 = -C (mod L)`:
//! splitting `x = lo + 2^252 hi` gives `x = lo - C hi (mod L)`, about 127 bits
//! shorter. [`reduce`] does that three times on 64-bit words and then brings
//! the result into `0..L`.
//!
//! [`reduce_wide`] and [`mul_add`] take secrets (the nonce and the signing
//! key). They have no branches, and index memory by constants only. The two
//! corrections at the end are masked additions whose masks come through
//! `subtle`'s `Choice` barrier. [`is_canonical`] is for public values only.
//!
//! Zeroization: results are written straight to the caller's buffer, which the
//! caller wipes when they are secret. The working values are locals of
//! straight-line code and of always-inlined helpers, so they only live in
//! registers and compiler spill slots, which Rust cannot reliably wipe; wiping
//! them would only force them into memory. For the same reason there are no
//! loops over them: at opt-level `z` and `s` those stay loops, which need the
//! words in an array in memory. On wasm32, [`mac`] multiplies 32-bit halves
//! inline to avoid `__multi3` returning each wide product through an unwiped
//! slot in linear memory.

use subtle::Choice;

/// `L = 2^252 + 27742317777372353535851937790883648493`.
pub(super) const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];

/// `2 L`.
const L2: [u64; 4] = [
    L[0] << 1,
    (L[1] << 1) | (L[0] >> 63),
    (L[2] << 1) | (L[1] >> 63),
    (L[3] << 1) | (L[2] >> 63),
];

/// `C = L - 2^252`.
const C: [u64; 2] = [L[0], L[1]];

/// The bits of word 3 below bit 252.
const MASK60: u64 = (1 << 60) - 1;

/// `acc + a * b + carry`, as `(low, high)`. Cannot overflow 128 bits.
#[inline(always)]
fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    #[cfg(target_arch = "wasm32")]
    let product = crate::utils::wasm_mul_wide(a, b);
    #[cfg(not(target_arch = "wasm32"))]
    let product = u128::from(a) * u128::from(b);
    let t = product + u128::from(acc) + u128::from(carry);
    (t as u64, (t >> 64) as u64)
}

/// `acc + a * (b0 + b1 2^64 + ...)` for the words `$acc`, which receive the low
/// words of the result, with the highest word in `$top`.
macro_rules! mac_row {
    ($a:expr; $(($acc:ident, $b:expr)),+; $top:ident) => {
        let carry = 0;
        $(let ($acc, carry) = mac($acc, $a, $b, carry);)+
        let $top = carry;
    };
}

/// All ones if `borrow`, 0 or -1, is -1, and else 0.
#[inline(always)]
fn borrow_mask(borrow: i128) -> u64 {
    let choice = Choice::from((borrow & 1) as u8);
    u64::from(choice.unwrap_u8()).wrapping_neg()
}

/// `a + (b & mask)` modulo `2^256`.
#[inline(always)]
fn add_masked(a: [u64; 4], b: &[u64; 4], mask: u64) -> [u64; 4] {
    let t0 = u128::from(a[0]) + u128::from(b[0] & mask);
    let t1 = u128::from(a[1]) + u128::from(b[1] & mask) + (t0 >> 64);
    let t2 = u128::from(a[2]) + u128::from(b[2] & mask) + (t1 >> 64);
    let t3 = u128::from(a[3]) + u128::from(b[3] & mask) + (t2 >> 64);
    [t0 as u64, t1 as u64, t2 as u64, t3 as u64]
}

/// The value below `L` congruent to `x`, for every `x < 2^512`.
#[inline(always)]
fn reduce(x: [u64; 8]) -> [u64; 4] {
    // x = lo + 2^252 h with h < 2^260.
    let h0 = (x[3] >> 60) | (x[4] << 4);
    let h1 = (x[4] >> 60) | (x[5] << 4);
    let h2 = (x[5] >> 60) | (x[6] << 4);
    let h3 = (x[6] >> 60) | (x[7] << 4);
    let h4 = x[7] >> 60;

    // p = C h < 2^385 = plo + 2^252 i with i < 2^133.
    let (p0, p1, p2, p3, p4) = (0, 0, 0, 0, 0);
    mac_row!(C[0]; (p0, h0), (p1, h1), (p2, h2), (p3, h3), (p4, h4); p5);
    mac_row!(C[1]; (p1, h0), (p2, h1), (p3, h2), (p4, h3), (p5, h4); p6);
    let i0 = (p3 >> 60) | (p4 << 4);
    let i1 = (p4 >> 60) | (p5 << 4);
    let i2 = (p5 >> 60) | (p6 << 4);

    // q = C i < 2^258 = qlo + 2^252 j with j < 2^6.
    let (q0, q1, q2) = (0, 0, 0);
    mac_row!(C[0]; (q0, i0), (q1, i1), (q2, i2); q3);
    mac_row!(C[1]; (q1, i0), (q2, i1), (q3, i2); q4);
    let j = (q3 >> 60) | (q4 << 4);

    // s = C j < 2^131.
    let (s0, s1) = (0, 0);
    mac_row!(j; (s0, C[0]), (s1, C[1]); s2);

    // x = lo - p = lo - (plo - q) = lo - plo + (qlo - s) (mod L), which is
    // above -2^252 - 2^131 and below 2^253. The words are those of its two's
    // complement form.
    let word = |t: i128, add0: u64, add1: u64, sub0: u64, sub1: u64| {
        (t >> 64) + i128::from(add0) + i128::from(add1) - i128::from(sub0) - i128::from(sub1)
    };
    let t0 = word(0, x[0], q0, p0, s0);
    let t1 = word(t0, x[1], q1, p1, s1);
    let t2 = word(t1, x[2], q2, p2, s2);
    let t3 = word(t2, x[3] & MASK60, q3 & MASK60, p3 & MASK60, 0);
    // A negative value plus 2 L is above 0, and either way it is now below 2 L.
    let r = add_masked(
        [t0 as u64, t1 as u64, t2 as u64, t3 as u64],
        &L2,
        borrow_mask(t3 >> 64),
    );

    // Subtract L, and add it back if that went below 0.
    let t0 = word(0, r[0], 0, L[0], 0);
    let t1 = word(t0, r[1], 0, L[1], 0);
    let t2 = word(t1, r[2], 0, L[2], 0);
    let t3 = word(t2, r[3], 0, L[3], 0);
    add_masked(
        [t0 as u64, t1 as u64, t2 as u64, t3 as u64],
        &L,
        borrow_mask(t3 >> 64),
    )
}

#[inline(always)]
pub(super) fn load(bytes: &[u8; 32]) -> [u64; 4] {
    let words = bytes.as_chunks::<8>().0;
    [
        u64::from_le_bytes(words[0]),
        u64::from_le_bytes(words[1]),
        u64::from_le_bytes(words[2]),
        u64::from_le_bytes(words[3]),
    ]
}

#[inline(always)]
pub(super) fn store(out: &mut [u8; 32], x: [u64; 4]) {
    let words = out.as_chunks_mut::<8>().0;
    words[0] = x[0].to_le_bytes();
    words[1] = x[1].to_le_bytes();
    words[2] = x[2].to_le_bytes();
    words[3] = x[3].to_le_bytes();
}

/// Sets `out` to the little-endian number `wide` modulo `L`.
pub(crate) fn reduce_wide(out: &mut [u8; 32], wide: &[u8; 64]) {
    let halves = wide.as_chunks::<32>().0;
    let [x0, x1, x2, x3] = load(&halves[0]);
    let [x4, x5, x6, x7] = load(&halves[1]);
    store(out, reduce([x0, x1, x2, x3, x4, x5, x6, x7]));
}

/// Sets `out` to `a * b + c` modulo `L`. The inputs are any little-endian
/// numbers, reduced or not: the sum is below `2^512` for all of them.
pub(crate) fn mul_add(out: &mut [u8; 32], a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) {
    let a = load(a);
    let b = load(b);
    let [x0, x1, x2, x3] = load(c);
    mac_row!(a[0]; (x0, b[0]), (x1, b[1]), (x2, b[2]), (x3, b[3]); x4);
    mac_row!(a[1]; (x1, b[0]), (x2, b[1]), (x3, b[2]), (x4, b[3]); x5);
    mac_row!(a[2]; (x2, b[0]), (x3, b[1]), (x4, b[2]), (x5, b[3]); x6);
    mac_row!(a[3]; (x3, b[0]), (x4, b[1]), (x5, b[2]), (x6, b[3]); x7);
    store(out, reduce([x0, x1, x2, x3, x4, x5, x6, x7]));
}

/// Whether the public little-endian number `s` is below `L`. Variable time.
pub(crate) fn is_canonical(s: &[u8; 32]) -> bool {
    load(s).iter().rev().lt(L.iter().rev())
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::scalar::Scalar;
    use num_bigint::BigUint;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::XorShift64;

    fn order() -> BigUint {
        (BigUint::from(1u8) << 252u32) + 27_742_317_777_372_353_535_851_937_790_883_648_493u128
    }

    fn to_bytes<const N: usize>(x: &BigUint) -> [u8; N] {
        let mut bytes = x.to_bytes_le();
        assert!(bytes.len() <= N);
        bytes.resize(N, 0);
        bytes.try_into().unwrap()
    }

    /// `reduce_wide` against big-integer division and dalek.
    fn check_reduce(x: &BigUint) {
        let wide = to_bytes(x);
        let mut actual = [0xa5; 32];
        reduce_wide(&mut actual, &wide);
        assert_eq!(actual, to_bytes(&(x % order())), "{x:x}");
        assert_eq!(
            actual,
            Scalar::from_bytes_mod_order_wide(&wide).to_bytes(),
            "{x:x}"
        );
    }

    /// `mul_add` against big-integer arithmetic and dalek.
    fn check_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) {
        let mut actual = [0xa5; 32];
        mul_add(&mut actual, a, b, c);
        let big = |x: &[u8; 32]| BigUint::from_bytes_le(x);
        assert_eq!(
            actual,
            to_bytes(&((big(a) * big(b) + big(c)) % order())),
            "{a:02x?} * {b:02x?} + {c:02x?}"
        );
        let scalar = |x: &[u8; 32]| Scalar::from_bytes_mod_order(*x);
        assert_eq!(
            actual,
            (scalar(a) * scalar(b) + scalar(c)).to_bytes(),
            "{a:02x?} * {b:02x?} + {c:02x?}"
        );
    }

    /// Words whose carries and splits are at their limits.
    const EDGE_WORDS: [u64; 8] = [
        0,
        1,
        MASK60,
        MASK60 + 1,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
        0x5555_5555_5555_5555,
    ];

    fn iterations(full: usize) -> usize {
        if cfg!(miri) { 8 } else { full }
    }

    #[test]
    fn test_constants() {
        let words = |x: &[u64]| {
            x.iter()
                .rev()
                .fold(BigUint::from(0u8), |acc, &word| (acc << 64u32) + word)
        };
        assert_eq!(words(&L), order());
        assert_eq!(words(&L2), order() * 2u8);
        assert_eq!(words(&C), order() - (BigUint::from(1u8) << 252u32));
        // The bounds in `reduce` follow from this one.
        assert!(words(&C) < BigUint::from(1u8) << 125u32);
    }

    /// Multiples of `L` and their neighbors, for the smallest, the largest
    /// and random quotients: where a missing or extra correction shows.
    #[test]
    fn test_reduce_wide_around_multiples_of_order() {
        let order = order();
        let max = (BigUint::from(1u8) << 512u32) - 1u8;
        let largest = &max / &order;
        let mut quotients: Vec<BigUint> = (0u8..8)
            .flat_map(|i| [BigUint::from(i), &largest - i])
            .collect();
        for shift in (0..260).step_by(if cfg!(miri) { 64 } else { 1 }) {
            quotients.push(BigUint::from(1u8) << shift);
            quotients.push((BigUint::from(1u8) << shift) - 1u8);
        }
        let mut rng = XorShift64::new(0x243f_6a88_85a3_08d3);
        for _ in 0..iterations(2000) {
            let mut quotient = [0u8; 40];
            for word in quotient.as_chunks_mut::<8>().0 {
                *word = rng.next_u64().to_le_bytes();
            }
            quotients.push(BigUint::from_bytes_le(&quotient) % &largest);
        }
        for quotient in quotients {
            let multiple = quotient * &order;
            for offset in [0u8, 1, 2] {
                check_reduce(&(&multiple + offset).min(max.clone()));
                if multiple >= BigUint::from(offset) {
                    check_reduce(&(&multiple - offset));
                }
            }
        }
        check_reduce(&max);
    }

    #[test]
    fn test_reduce_wide_edge_and_random_words() {
        let mut rng = XorShift64::new(0x1319_8a2e_0370_7344);
        for i in 0..iterations(20_000) {
            let mut wide = [0u8; 64];
            for word in wide.as_chunks_mut::<8>().0 {
                let random = rng.next_u64();
                let edge = EDGE_WORDS[(random >> 61) as usize];
                *word = if i % 2 == 0 { edge } else { random }.to_le_bytes();
            }
            check_reduce(&BigUint::from_bytes_le(&wide));
        }
    }

    /// All combinations of operands at the limits of the scalars and of the
    /// type, then random ones.
    #[test]
    fn test_mul_add_edge_and_random_operands() {
        let mut edges: Vec<[u8; 32]> = vec![[0; 32], [0xff; 32]];
        for delta in 0u8..=2 {
            edges.push(to_bytes(&(order() + delta)));
            edges.push(to_bytes(&(order() - delta)));
        }
        edges.push(to_bytes(&BigUint::from(1u8)));
        // A clamped secret scalar's smallest and largest value.
        edges.push(to_bytes(&(BigUint::from(1u8) << 254u32)));
        edges.push(to_bytes(&((BigUint::from(1u8) << 255u32) - 8u8)));
        for a in &edges {
            for b in &edges {
                for c in edges.iter().step_by(if cfg!(miri) { 4 } else { 1 }) {
                    check_mul_add(a, b, c);
                }
            }
        }

        let mut rng = XorShift64::new(0xa409_3822_299f_31d0);
        let mut random = || {
            let mut x = [0u8; 32];
            for word in x.as_chunks_mut::<8>().0 {
                *word = rng.next_u64().to_le_bytes();
            }
            x
        };
        for _ in 0..iterations(10_000) {
            check_mul_add(&random(), &random(), &random());
        }
    }

    #[test]
    fn test_is_canonical() {
        let check = |s: &[u8; 32]| {
            let expected = BigUint::from_bytes_le(s) < order();
            assert_eq!(is_canonical(s), expected, "{s:02x?}");
            assert_eq!(
                bool::from(Scalar::from_canonical_bytes(*s).is_some()),
                expected,
                "{s:02x?}"
            );
        };
        for delta in 0u8..=2 {
            check(&to_bytes(&(order() + delta)));
            check(&to_bytes(&(order() - delta)));
        }
        // Each word of `L` one up and one down, with the others equal.
        for i in 0..4 {
            for delta in [1, u64::MAX] {
                let mut words = L;
                words[i] = words[i].wrapping_add(delta);
                let mut s = [0u8; 32];
                store(&mut s, words);
                check(&s);
            }
        }
        check(&[0; 32]);
        check(&[0xff; 32]);
        let mut rng = XorShift64::new(0x082e_fa98_ec4e_6c89);
        for _ in 0..iterations(2000) {
            let mut s = [0u8; 32];
            for word in s.as_chunks_mut::<8>().0 {
                *word = rng.next_u64().to_le_bytes();
            }
            s[31] &= 0x1f;
            check(&s);
        }
    }
}
