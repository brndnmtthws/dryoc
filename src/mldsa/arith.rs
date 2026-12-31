//! FIPS 204 polynomial arithmetic modulo 8380417.

use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
use super::mldsa_neon;
#[cfg(target_arch = "x86_64")]
use super::mldsa_x86_64;

pub(super) const N: usize = 256;
pub(super) const Q: i32 = 8_380_417;
pub(super) const QINV: i32 = 58_728_449; // q^-1 mod 2^32
pub(super) const INVERSE_SCALE: i32 = 41_978; // 2^64 / 256 mod q

/// The FIPS 204 roots in bit-reversed order, multiplied by 2^32 mod q.
pub(super) const ZETAS: [i32; N] = {
    let mut powers = [0; N];
    let mut value = (1i64 << 32) % Q as i64;
    let mut i = 0;
    while i < N {
        powers[(i as u8).reverse_bits() as usize] = value as i32;
        value = value * 1753 % Q as i64;
        i += 1;
    }
    powers
};

pub(super) struct Poly(pub(super) [i32; N]);

impl Poly {
    fn wipe(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl Drop for Poly {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl ZeroizeOnDrop for Poly {}

impl Poly {
    pub(super) const fn zero() -> Self {
        Self([0; N])
    }
}

/// Canonicalize a coefficient in [-q, q).
#[inline(always)]
pub(super) fn nonnegative(x: i32) -> i32 {
    x + ((x >> 31) & Q)
}

#[inline(always)]
pub(super) fn add(x: i32, y: i32) -> i32 {
    nonnegative(x + y - Q)
}

#[inline(always)]
pub(super) fn sub(x: i32, y: i32) -> i32 {
    nonnegative(x - y)
}

/// Center a canonical coefficient in [-(q-1)/2, (q-1)/2].
#[inline(always)]
pub(super) fn centered(x: i32) -> i32 {
    x - ((((Q - 1) / 2 - x) >> 31) & Q)
}

#[inline(always)]
fn reduce_product(product: i64) -> i32 {
    let low = (product as i32).wrapping_mul(QINV);
    nonnegative(((product - i64::from(low) * i64::from(Q)) >> 32) as i32)
}

#[inline(always)]
pub(super) fn mul(x: i32, y: i32) -> i32 {
    reduce_product(i64::from(x) * i64::from(y))
}

#[inline(always)]
pub(super) fn forward_stage(poly: &mut Poly, len: usize) {
    let groups = N / (2 * len);
    let roots = &ZETAS[groups..2 * groups];
    for (group, &root) in poly.0.chunks_exact_mut(2 * len).zip(roots) {
        let (left, right) = group.split_at_mut(len);
        for (x, y) in left.iter_mut().zip(right) {
            let t = mul(*y, root);
            *y = sub(*x, t);
            *x = add(*x, t);
        }
    }
}

#[inline(always)]
pub(super) fn inverse_stage(poly: &mut Poly, len: usize) {
    let groups = N / (2 * len);
    let roots = &ZETAS[groups..2 * groups];
    for (group, &root) in poly.0.chunks_exact_mut(2 * len).zip(roots.iter().rev()) {
        let (left, right) = group.split_at_mut(len);
        for (x, y) in left.iter_mut().zip(right) {
            let t = sub(*x, *y);
            *x = add(*x, *y);
            *y = mul(t, Q - root);
        }
    }
}

// The callers wipe polynomial storage on drop. The butterflies and
// multiply-adds keep intermediate coefficients in registers and spill slots.
#[derive(Clone, Copy)]
pub(super) enum Arith {
    Soft,
    #[cfg(target_arch = "x86_64")]
    X86_64(mldsa_x86_64::Kernel),
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    Neon(crate::aarch64::Neon),
}

#[inline]
pub(super) fn matrix_candidates(bytes: &[u8; 24]) -> impl Iterator<Item = i32> + Clone + '_ {
    bytes
        .as_chunks::<3>()
        .0
        .iter()
        .map(|&[lo, mid, hi]| i32::from_le_bytes([lo, mid, hi & 0x7f, 0]))
}

#[inline]
pub(super) fn accept_candidates(out: &mut [i32], values: impl Iterator<Item = i32>) -> usize {
    let mut used = 0;
    for (slot, value) in out.iter_mut().zip(values.filter(|&v| v < Q)) {
        *slot = value;
        used += 1;
    }
    used
}

impl Arith {
    pub(super) fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        if let Some(kernel) = mldsa_x86_64::detect() {
            return Self::X86_64(kernel);
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Some(neon) = crate::aarch64::Neon::new() {
            return Self::Neon(neon);
        }
        Self::Soft
    }

    /// Every backend the running CPU supports, portable first.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Self> {
        let all = core::iter::once(Self::Soft);
        #[cfg(target_arch = "x86_64")]
        let all = all.chain(mldsa_x86_64::Kernel::all().map(Self::X86_64));
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        let all = all.chain(crate::aarch64::Neon::new().map(Self::Neon));
        all.collect()
    }

    /// Runs `f`, which is compiled for the vector backend's instruction set
    /// where that is more than the target's, so that LLVM vectorizes its
    /// loops with it. The result is the same on every backend.
    #[inline]
    pub(super) fn vectorize<R>(self, f: impl FnOnce() -> R) -> R {
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            return kernel.vectorize(f);
        }
        f()
    }

    /// Fold a matrix row into one wide Montgomery reduction per coefficient.
    /// Verification additionally subtracts c*t1. With canonical inputs the
    /// wide sum is in (-q², 7*q²), so the signed quotient fits in (-q, q).
    pub(super) fn row_product<const L: usize>(
        self,
        out: &mut Poly,
        row: &[Poly; L],
        v: &[Poly; L],
        subtract: Option<(&Poly, &Poly)>,
    ) {
        const { assert!(L <= 7) };
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            kernel.row_product(out, row, v, subtract);
            return;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Self::Neon(token) = self {
            mldsa_neon::row_product(token, out, row, v, subtract);
            return;
        }
        for (i, x) in out.0.iter_mut().enumerate() {
            let mut sum = subtract.map_or(0, |(a, b)| -i64::from(a.0[i]) * i64::from(b.0[i]));
            for (a, b) in row.iter().zip(v) {
                sum += i64::from(a.0[i]) * i64::from(b.0[i]);
            }
            *x = reduce_product(sum);
        }
    }

    /// Decode public 23-bit matrix candidates in stream order, stopping
    /// when `out` fills. The SIMD fast path only consumes complete groups.
    pub(super) fn sample_matrix_block(
        self,
        out: &mut [i32],
        bytes: &[u8; crate::keccak::RATE_128],
    ) -> usize {
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            return kernel.sample_matrix_block(out, bytes);
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Self::Neon(token) = self {
            return mldsa_neon::sample_matrix_block(token, out, bytes);
        }
        let mut used = 0;
        for group in bytes.as_chunks::<24>().0 {
            let tail = &mut out[used..];
            if tail.is_empty() {
                break;
            }
            let values = matrix_candidates(group);
            if let Some(dst) = tail.first_chunk_mut::<8>() {
                let mut valid = true;
                for (slot, value) in dst.iter_mut().zip(values.clone()) {
                    *slot = value;
                    valid &= value < Q;
                }
                if valid {
                    used += 8;
                    continue;
                }
            }
            used += accept_candidates(tail, values);
        }
        used
    }

    /// Unpacks 20-bit coefficients.
    pub(super) fn unpack20(self, poly: &mut Poly, bytes: &[u8; N * 20 / 8]) {
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            kernel.unpack20(poly, bytes);
            return;
        }
        super::unpack::<20, 2, 5>(poly, bytes, |x| x);
    }

    /// Forward NTT of canonical coefficients; twiddles cancel the Montgomery
    /// factor.
    pub(super) fn forward(self, poly: &mut Poly) {
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            kernel.forward(poly);
            return;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Self::Neon(token) = self {
            mldsa_neon::forward(token, poly);
            return;
        }
        let mut len = N / 2;
        while len > 0 {
            forward_stage(poly, len);
            len >>= 1;
        }
    }

    /// Inverse NTT also multiplies by R to cancel the pointwise product's 1/R.
    pub(super) fn inverse_product(self, poly: &mut Poly) {
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            kernel.inverse_product(poly);
            return;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Self::Neon(token) = self {
            mldsa_neon::inverse_product(token, poly);
            return;
        }
        let mut len = 1;
        while len < N {
            inverse_stage(poly, len);
            len <<= 1;
        }
        for x in &mut poly.0 {
            *x = mul(*x, INVERSE_SCALE);
        }
    }

    /// The product of `a` and `b`, given in the NTT domain and canonical, as
    /// ordinary coefficients. They are centered as far as small ones are
    /// concerned: those whose centered value is below `q / 8` in magnitude
    /// are that value, the others some representative in `(-0.76 q, 0.76 q)`,
    /// which is at least `q / 8` in magnitude as well.
    pub(super) fn product(self, out: &mut Poly, a: &Poly, b: &Poly) {
        #[cfg(target_arch = "x86_64")]
        if let Self::X86_64(kernel) = self {
            kernel.product(out, a, b);
            return;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Self::Neon(token) = self {
            mldsa_neon::multiply(token, out, a, b);
            self.inverse_product(out);
            for x in &mut out.0 {
                *x = centered(*x);
            }
            return;
        }
        for ((out, &a), &b) in out.0.iter_mut().zip(&a.0).zip(&b.0) {
            *out = mul(a, b);
        }
        self.inverse_product(out);
        for x in &mut out.0 {
            *x = centered(*x);
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    #[test]
    fn zeroize_clears_every_coefficient() {
        let mut poly = Poly(core::array::from_fn(|i| (i as i32 + 1) * 257));
        poly.wipe();
        assert_eq!(poly.0, [0; N]);
    }

    #[test]
    fn row_products_match_modular_sums() {
        use crate::utils::test_util::XorShift64;

        fn check<const L: usize>() {
            let mut rng = XorShift64::new(0x726f_775f_7072_6f64);
            let mut row = [const { Poly::zero() }; L];
            let mut v = [const { Poly::zero() }; L];
            let mut c = Poly::zero();
            let mut t1 = Poly::zero();
            for i in 0..N {
                // Adjacent vector lanes include the widest positive sum,
                // the most negative verifier sum, cancellation, and random
                // data.
                let mut pair = || match i % 4 {
                    0 => (Q - 1, Q - 1),
                    1 => (0, Q - 1),
                    _ => (
                        (rng.next_u64() % Q as u64) as i32,
                        (rng.next_u64() % Q as u64) as i32,
                    ),
                };
                for j in 0..L {
                    (row[j].0[i], v[j].0[i]) = pair();
                }
                (c.0[i], t1.0[i]) = match i % 4 {
                    1 => (Q - 1, Q - 1),
                    2 => (row[0].0[i], v[0].0[i]),
                    _ => pair(),
                };
            }
            for subtract in [None, Some((&c, &t1))] {
                for arith in Arith::all() {
                    let mut out = Poly::zero();
                    arith.row_product(&mut out, &row, &v, subtract);
                    for (i, &x) in out.0.iter().enumerate() {
                        let sum: i64 = row
                            .iter()
                            .zip(&v)
                            .map(|(a, b)| i64::from(a.0[i]) * i64::from(b.0[i]))
                            .sum();
                        let correction =
                            subtract.map_or(0, |(a, b)| i64::from(a.0[i]) * i64::from(b.0[i]));
                        assert!((0..Q).contains(&x));
                        // Multiply the result back by R. The reference uses
                        // ordinary integer division, not Montgomery arithmetic.
                        assert_eq!(
                            (i64::from(x) << 32) % i64::from(Q),
                            (sum - correction).rem_euclid(i64::from(Q))
                        );
                    }
                }
            }
        }
        check::<5>();
        check::<7>();
    }

    #[test]
    fn unpack20_matches_bits() {
        use crate::utils::test_util::XorShift64;

        let mut rng = XorShift64::new(0x756e_7061_636b_3230);
        for round in 0..16 {
            let bytes: [u8; N * 20 / 8] = core::array::from_fn(|_| {
                if round == 0 {
                    0xff
                } else {
                    rng.next_u64() as u8
                }
            });
            let expected: [i32; N] = core::array::from_fn(|i| {
                (0..20)
                    .map(|j| 20 * i + j)
                    .map(|bit| i32::from(bytes[bit / 8] >> (bit % 8) & 1) << (bit % 20))
                    .sum()
            });
            for arith in Arith::all() {
                let mut poly = Poly::zero();
                arith.unpack20(&mut poly, &bytes);
                assert_eq!(poly.0, expected);
            }
        }
    }

    #[test]
    fn matrix_candidates_preserve_order_and_bounds() {
        use crate::keccak::RATE_128;
        const COUNT: usize = RATE_128 / 3;
        for reject_mask in 0u16..256 {
            let mut block = [0; RATE_128];
            let values: [i32; COUNT] = core::array::from_fn(|i| {
                if reject_mask & (1 << (i % 8)) != 0 {
                    [Q, Q + 1, 0x7fffff][i % 3]
                } else {
                    [0, Q - 1, i as i32 * 137_591][i % 3]
                }
            });
            for (i, (&v, bytes)) in values.iter().zip(block.as_chunks_mut::<3>().0).enumerate() {
                bytes.copy_from_slice(&v.to_le_bytes()[..3]);
                bytes[2] |= (i as u8 & 1) << 7;
            }
            for capacity in [0, 1, 7, 8, 9, COUNT - 1, COUNT] {
                for arith in Arith::all() {
                    let mut out = [-1; COUNT + 2];
                    let used = arith.sample_matrix_block(&mut out[1..1 + capacity], &block);
                    assert!(
                        out[1..1 + used].iter().copied().eq(values
                            .iter()
                            .copied()
                            .filter(|&v| v < Q)
                            .take(capacity))
                    );
                    assert_eq!(out[0], -1);
                    assert_eq!(out[1 + capacity], -1);
                }
            }
        }
    }

    #[test]
    fn vector_transforms_match_portable_at_bounds() {
        for arith in Arith::all() {
            check_transforms(arith);
        }
    }

    fn check_transforms(simd: Arith) {
        use crate::utils::test_util::XorShift64;

        let check = |input: [i32; N]| {
            // Feed the original input to each transform. In particular, all
            // q-1 reaches 256*(q-1) on the inverses' unreduced sum path.
            for (name, transform) in [
                ("forward", Arith::forward as fn(Arith, &mut Poly)),
                ("inverse_product", Arith::inverse_product),
            ] {
                let mut expected = Poly(input);
                let mut actual = Poly(input);
                transform(Arith::Soft, &mut expected);
                transform(simd, &mut actual);
                assert_eq!(actual.0, expected.0, "{name}");
                assert!(actual.0.iter().all(|x| (0..Q).contains(x)), "{name}");
            }
        };
        check([0; N]);
        check([Q - 1; N]);
        check(core::array::from_fn(|i| [0, Q - 1][i % 2]));
        // Maximize the final difference in both directions as well as the sum.
        for halves in [[0, Q - 1], [Q - 1, 0]] {
            check(core::array::from_fn(|i| halves[i / (N / 2)]));
        }
        // Factors up to the bounds, including those whose Montgomery products
        // are all next to q/2 or -q/2 and add up in the inverse transform.
        let check_product = |a: [i32; N], b: [i32; N]| {
            let (a, b) = (Poly(a), Poly(b));
            let (mut expected, mut actual) = (Poly::zero(), Poly::zero());
            Arith::Soft.product(&mut expected, &a, &b);
            simd.product(&mut actual, &a, &b);
            for (&x, &expected) in actual.0.iter().zip(&expected.0) {
                assert_eq!(x.rem_euclid(Q), expected.rem_euclid(Q));
                assert!(i64::from(x.abs()) * 100 < i64::from(Q) * 76);
                assert_eq!(expected.abs() < Q / 8, x.abs() < Q / 8);
                assert!(x == expected || expected.abs() >= Q / 8);
            }
        };
        let one = ((1i64 << 32) % i64::from(Q)) as i32;
        for x in [0, 1, Q / 2 - 1, Q / 2, Q / 2 + 1, Q - 1] {
            for y in [1, one, Q - one, Q - 1] {
                check_product([x; N], [y; N]);
                check_product(
                    core::array::from_fn(|i| if i < N / 2 { x } else { Q - 1 - x }),
                    [y; N],
                );
            }
        }
        let mut rng = XorShift64::new(0x6d6c_6473_615f_6e74);
        for _ in 0..if cfg!(miri) { 3 } else { 1024 } {
            let mut random = || core::array::from_fn(|_| (rng.next_u64() % Q as u64) as i32);
            // A product with coefficients on both sides of the bound.
            let mut small = Poly(random());
            for x in &mut small.0 {
                *x = nonnegative(*x % (Q / 4) - Q / 8);
            }
            let mut unit = Poly::zero();
            unit.0[0] = 1;
            Arith::Soft.forward(&mut small);
            Arith::Soft.forward(&mut unit);
            check_product(small.0, unit.0);
            check_product(random(), random());
        }
        for _ in 0..if cfg!(miri) { 3 } else { 4096 } {
            check(core::array::from_fn(|_| {
                let r = rng.next_u64();
                match r & 7 {
                    0 | 1 => 0,
                    2 => 1,
                    3 | 4 => Q - 1,
                    5 => Q - 2,
                    _ => ((r >> 3) % Q as u64) as i32,
                }
            }));
        }
    }

    #[test]
    fn ntt_product_matches_negacyclic_convolution() {
        let a = core::array::from_fn::<_, N, _>(|i| ((i * 527_913 + 25) % Q as usize) as i32);
        let b = core::array::from_fn::<_, N, _>(|i| ((i * 819_679 + 4) % Q as usize) as i32);
        let expected = core::array::from_fn::<_, N, _>(|i| {
            let mut sum = 0i64;
            for (j, &a) in a.iter().enumerate() {
                let term = i64::from(a) * i64::from(b[(i + N - j) % N]);
                sum += if j <= i { term } else { -term };
            }
            sum.rem_euclid(i64::from(Q)) as i32
        });
        for arith in Arith::all() {
            let mut a = Poly(a);
            let mut b = Poly(b);
            arith.forward(&mut a);
            arith.forward(&mut b);
            let mut product = Poly::zero();
            arith.product(&mut product, &a, &b);
            assert_eq!(product.0.map(|x| x.rem_euclid(Q)), expected);
        }
    }
}
