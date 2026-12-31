//! ML-DSA-65 and ML-DSA-87, using the Pure ML-DSA interface in FIPS 204.
//! Polynomial code is shared across parameter sets. Unlike ML-KEM, which
//! uses q=3329, these polynomials need 32-bit coefficients and 64-bit products.
//! The transforms and products go through [`Arith`], which picks a vector
//! backend at runtime; the loops around them are written for LLVM to vectorize
//! and run under the backend's instruction set through [`Arith::vectorize`].

mod arith;
mod compact;
#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
mod mldsa_neon;
#[cfg(target_arch = "x86_64")]
mod mldsa_x86_64;
mod sampling;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use self::arith::{Arith, N, Poly, Q, add, nonnegative};
use self::sampling::{challenge, mask_vector, matrix_rows, public_challenge, secret_vector};
use crate::constant_time::ct_eq_bytes;
use crate::error::{Error, ErrorContext};
use crate::keccak::{Chain, DOMAIN_SHAKE, RATE_128, RATE_256, ROUNDS_FULL, Sponge, hash};
use crate::utils::WideZeroizing;

const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const D: usize = 13;
const PUBLIC_POLY_BYTES: usize = N * 10 / 8;
const RESPONSE_POLY_BYTES: usize = N * 20 / 8;
const HIGH_POLY_BYTES: usize = N * 4 / 8;
// FIPS 204 Appendix C, Table 3, including NIST's July 2026 correction.
const MAX_SIGN_ATTEMPTS: u16 = 821;

pub(crate) type MlDsa65 = Params<6, 5, 4, 49, 48, 55>;
pub(crate) type MlDsa87 = Params<8, 7, 2, 60, 64, 75>;

pub(crate) struct Params<
    const K: usize,
    const L: usize,
    const ETA: i32,
    const TAU: usize,
    const C: usize,
    const OMEGA: usize,
>;

#[derive(ZeroizeOnDrop)]
pub(crate) struct PrivateKey<const K: usize, const L: usize> {
    rho: [u8; 32],
    key: [u8; 32],
    tr: [u8; 64],
    // Each polynomial wipes its own storage on drop.
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
}

impl<const K: usize, const L: usize> PrivateKey<K, L> {
    pub(crate) const fn zero() -> Self {
        Self {
            rho: [0; 32],
            key: [0; 32],
            tr: [0; 64],
            s1: [const { Poly::zero() }; L],
            s2: [const { Poly::zero() }; K],
            t0: [const { Poly::zero() }; K],
        }
    }
}

// The 4-, 10- and 20-bit encodings repeat on a byte boundary after 2, 4
// and 2 coefficients respectively. A group fits in one register, without
// a bit-count dependency between groups.
fn pack<const BITS: usize, const COEFFS: usize, const BYTES: usize>(
    out: &mut [u8],
    poly: &Poly,
    value: impl Fn(i32) -> i32,
) {
    const { assert!(BITS * COEFFS == 8 * BYTES && BYTES <= 8 && N.is_multiple_of(COEFFS)) };
    for (bytes, group) in out
        .as_chunks_mut::<BYTES>()
        .0
        .iter_mut()
        .zip(poly.0.as_chunks::<COEFFS>().0)
    {
        let mut word = 0u64;
        for (i, &x) in group.iter().enumerate() {
            word |= (value(x) as u64) << (i * BITS);
        }
        bytes.copy_from_slice(&word.to_le_bytes()[..BYTES]);
    }
}

fn unpack<const BITS: usize, const COEFFS: usize, const BYTES: usize>(
    poly: &mut Poly,
    input: &[u8],
    value: impl Fn(i32) -> i32,
) {
    const { assert!(BITS * COEFFS == 8 * BYTES && BYTES <= 8 && N.is_multiple_of(COEFFS)) };
    for (group, bytes) in poly
        .0
        .as_chunks_mut::<COEFFS>()
        .0
        .iter_mut()
        .zip(input.as_chunks::<BYTES>().0)
    {
        let mut le = [0; 8];
        le[..BYTES].copy_from_slice(bytes);
        let word = u64::from_le_bytes(le);
        for (i, x) in group.iter_mut().enumerate() {
            *x = value(((word >> (i * BITS)) & ((1 << BITS) - 1)) as i32);
        }
    }
}

// FIPS 204 Algorithm 36 for alpha=(q-1)/16. 1025/2^22 approximates
// 128/alpha on the rounded input. The 16th high digit maps back to zero,
// which takes one from the low part because 16*alpha is q-1.
#[inline(always)]
fn decompose(x: i32) -> (i32, i32) {
    let high = ((((x + 127) >> 7) * 1025) + (1 << 21)) >> 22;
    (high & 15, x - high * (2 * GAMMA2) - (high >> 4))
}

/// Splits a row of the commitment into its high digits, which are packed
/// into `packed` as well, and its centered low parts, which replace it.
#[inline]
fn split_commitment(packed: &mut [u8; HIGH_POLY_BYTES], digits: &mut [u8; N], w: &mut Poly) {
    // Two loops, each of which LLVM vectorizes.
    for (digit, x) in digits.iter_mut().zip(&mut w.0) {
        let (high, low) = decompose(*x);
        *digit = high as u8;
        *x = low;
    }
    pack_digits(packed, digits);
}

/// The checks and hints for a row of the commitment `w`, given as the high
/// digits in `hints` and the low parts in `low` by [`split_commitment`], with
/// c*s2 and c*t0 as [`Arith::product`] returns them.
/// Returns -1 or 0 for whether the row rejects the signing attempt, and the
/// number of ones in the hints, which replace the digits and are meaningless
/// if the row is rejected.
///
/// FIPS 204 checks LowBits(w - cs2) and computes MakeHint(-ct0, w - cs2 +
/// ct0) (Algorithm 39). No coefficient of cs2 exceeds `beta`, so the low bits
/// of w - cs2 are below `GAMMA2 - beta` if and only if `low - cs2` is, and
/// then they are equal and w - cs2 has the high digit of w. The hint tells
/// whether adding ct0, which is smaller than `GAMMA2`, leaves the interval
/// of that digit. The interval excludes its lower bound, except that of
/// digit 0, where Decompose moves the bound (Algorithm 36, line 4).
#[inline]
fn make_hints(hints: &mut [u8; N], low: &Poly, cs2: &Poly, ct0: &Poly, beta: i32) -> (i32, i32) {
    let (mut reject, mut weight) = (0, 0);
    for (((hint, &low), &cs2), &ct0) in hints.iter_mut().zip(&low.0).zip(&cs2.0).zip(&ct0.0) {
        let low = low - cs2;
        reject |= (GAMMA2 - beta - 1 - low.abs()) >> 31;
        reject |= (GAMMA2 - 1 - ct0.abs()) >> 31;
        // Doubled, to place the bounds between the values.
        let zero_digit = i32::from(*hint).wrapping_sub(1) >> 31 & 1;
        let moved = 2 * (low + ct0) + zero_digit;
        let outside = ((moved + 2 * GAMMA2 - 1) | (2 * GAMMA2 + 1 - moved)) >> 31 & 1;
        *hint = outside as u8;
        weight += outside;
    }
    (reject, weight)
}

/// UseHint (FIPS 204 Algorithm 40) for a row: replaces the packed hints by
/// the packed high digits they correct.
#[inline]
fn use_hints(row: &mut [u8; HIGH_POLY_BYTES], w: &Poly) {
    let mut digits = WideZeroizing::new([0u8; N]);
    for (digits, &byte) in digits.as_chunks_mut::<2>().0.iter_mut().zip(&*row) {
        *digits = [byte & 1, byte >> 4];
    }
    for (digit, &w) in digits.iter_mut().zip(&w.0) {
        let (high, low) = decompose(w);
        let hint = i32::from(*digit);
        *digit = ((high + if low > 0 { hint } else { -hint }) & 15) as u8;
    }
    pack_digits(row, &digits);
}

fn message_digest(out: &mut [u8; 64], tr: &[u8; 64], message: &[u8], context: &[u8]) {
    hash::<RATE_256>(
        out,
        DOMAIN_SHAKE,
        &[tr, &[0, context.len() as u8], context, message],
    );
}

/// Packs high digits, two to a byte.
#[inline]
fn pack_digits(out: &mut [u8; HIGH_POLY_BYTES], digits: &[u8; N]) {
    for (byte, &[a, b]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = a | (b << 4);
    }
}

/// FIPS 204 Algorithm 20. Hint indices are sorted by definition.
fn pack_hints<const K: usize>(indices: &mut [u8], stops: &mut [u8], hints: &[[u8; N]; K]) {
    indices.fill(0);
    let mut used = 0;
    for (row, stop) in hints.iter().zip(stops) {
        for (index, &bit) in row.iter().enumerate() {
            if bit != 0 {
                indices[used] = index as u8;
                used += 1;
            }
        }
        *stop = used as u8;
    }
}

/// FIPS 204 Algorithm 21. Store each public hint in the low bit of its
/// coefficient's nibble. Verification replaces these flags with high digits.
fn unpack_hints<const K: usize>(
    indices: &[u8],
    stops: &[u8],
) -> Option<WideZeroizing<[[u8; HIGH_POLY_BYTES]; K]>> {
    let mut out = WideZeroizing::new([[0; HIGH_POLY_BYTES]; K]);
    let mut start = 0;
    for (row, &stop) in out.iter_mut().zip(stops) {
        let entries = indices.get(start..usize::from(stop))?;
        if entries.windows(2).any(|pair| pair[0] >= pair[1]) {
            return None;
        }
        for &index in entries {
            row[usize::from(index / 2)] |= 1 << (4 * (index & 1));
        }
        start = usize::from(stop);
    }
    indices[start..].iter().all(|&x| x == 0).then_some(out)
}

#[cfg(feature = "alloc")]
fn expand_matrix<const L: usize>(
    arith: Arith,
    rho: &[u8; 32],
    rows: usize,
) -> Result<alloc::vec::Vec<[Poly; L]>, Error> {
    let mut matrix = alloc::vec::Vec::new();
    matrix
        .try_reserve_exact(rows)
        .map_err(|_| Error::allocation_failed(ErrorContext::Signature))?;
    matrix.resize_with(rows, || [const { Poly::zero() }; L]);
    sampling::sample_matrix(arith, &mut matrix, rho);
    Ok(matrix)
}

impl<
    const K: usize,
    const L: usize,
    const ETA: i32,
    const TAU: usize,
    const C: usize,
    const OMEGA: usize,
> Params<K, L, ETA, TAU, C, OMEGA>
{
    const BETA: i32 = ETA * TAU as i32;
    pub(crate) const PK_LEN: usize = 32 + K * PUBLIC_POLY_BYTES;
    pub(crate) const SIG_LEN: usize = C + L * RESPONSE_POLY_BYTES + OMEGA + K;

    /// KeyGen_internal (FIPS 204 Algorithm 6).
    pub(crate) fn keygen<const PK: usize>(
        seed: &[u8; 32],
        public_key: &mut [u8; PK],
        private: &mut PrivateKey<K, L>,
    ) {
        Self::keygen_with(Arith::detect(), seed, public_key, private);
    }

    fn keygen_with<const PK: usize>(
        arith: Arith,
        seed: &[u8; 32],
        public_key: &mut [u8; PK],
        private: &mut PrivateKey<K, L>,
    ) {
        const { assert!(PK == Self::PK_LEN) };
        let mut expanded = Zeroizing::new([0u8; 128]);
        hash::<RATE_256>(
            &mut expanded[..],
            DOMAIN_SHAKE,
            &[seed, &[K as u8, L as u8]],
        );
        let (rho, rest) = expanded.split_first_chunk::<32>().expect("rho");
        let (rho_prime, key) = rest.split_first_chunk::<64>().expect("rho prime");
        private.rho.copy_from_slice(rho);
        private.key.copy_from_slice(key);
        secret_vector(arith, &mut private.s1, rho_prime, 0, ETA);
        secret_vector(arith, &mut private.s2, rho_prime, L as u16, ETA);
        for poly in &mut private.s1 {
            arith.forward(poly);
        }

        #[cfg(feature = "alloc")]
        if sampling::three_rows::<L>() {
            return Self::keygen_rows::<3>(arith, public_key, private);
        }
        Self::keygen_rows::<1>(arith, public_key, private);
    }

    /// The part of [`keygen_with`](Self::keygen_with) that uses the matrix,
    /// expanding `R` rows at a time. `private` holds rho, s1 in the NTT
    /// domain and s2.
    fn keygen_rows<const R: usize>(
        arith: Arith,
        public_key: &mut [u8],
        private: &mut PrivateKey<K, L>,
    ) {
        assert!(K.is_multiple_of(R));
        let (prefix, encoded_rows) = public_key.split_at_mut(32);
        prefix.copy_from_slice(&private.rho);
        let mut tr = Sponge::<RATE_256, ROUNDS_FULL>::new();
        let mut previous: &[u8] = prefix;
        let mut t1 = Poly::zero();
        let mut rows = [const { [const { Poly::zero() }; L] }; R];
        for (i, ((s2, t0), encoded)) in private
            .s2
            .as_chunks_mut::<R>()
            .0
            .iter_mut()
            .zip(private.t0.as_chunks_mut::<R>().0)
            .zip(encoded_rows.chunks_exact_mut(R * PUBLIC_POLY_BYTES))
            .enumerate()
        {
            // Hash completed public rows alongside expansion of the next.
            tr.absorb_alongside(previous, |companion| {
                matrix_rows(arith, &mut rows, &private.rho, R * i, Some(companion))
            });
            for (((row, s2), t0), encoded) in rows
                .iter()
                .zip(s2)
                .zip(t0)
                .zip(encoded.as_chunks_mut::<PUBLIC_POLY_BYTES>().0)
            {
                arith.row_product(&mut t1, row, &private.s1, None);
                arith.inverse_product(&mut t1);
                arith.vectorize(|| {
                    for ((high, low), &noise) in t1.0.iter_mut().zip(&mut t0.0).zip(&s2.0) {
                        let t = add(*high, noise);
                        *high = (t + (1 << (D - 1)) - 1) >> D;
                        *low = nonnegative(t - (*high << D));
                    }
                });
                pack::<10, 4, 5>(encoded, &t1, |x| x);
                arith.forward(t0);
                arith.forward(s2);
            }
            previous = encoded;
        }
        tr.absorb(previous);
        tr.pad(DOMAIN_SHAKE);
        tr.squeeze(&mut private.tr);
    }

    /// Pure ML-DSA.Sign and Sign_internal (FIPS 204 Algorithms 2 and 7).
    pub(crate) fn sign<const SIG: usize>(
        private: &PrivateKey<K, L>,
        message: &[u8],
        context: &[u8],
        random: &[u8; 32],
        signature: &mut [u8; SIG],
    ) -> Result<(), Error> {
        Self::sign_with(
            Arith::detect(),
            private,
            message,
            context,
            random,
            signature,
        )
    }

    fn sign_with<const SIG: usize>(
        arith: Arith,
        private: &PrivateKey<K, L>,
        message: &[u8],
        context: &[u8],
        random: &[u8; 32],
        signature: &mut [u8; SIG],
    ) -> Result<(), Error> {
        const { assert!(SIG == Self::SIG_LEN) };
        let mut mu = Zeroizing::new([0; 64]);
        message_digest(&mut mu, &private.tr, message, context);
        let mut rho_prime = Zeroizing::new([0; 64]);
        hash::<RATE_256>(
            &mut rho_prime[..],
            DOMAIN_SHAKE,
            &[&private.key, random, &mu[..]],
        );

        // Cache public rows on the heap across attempts when available. On
        // allocation-free targets expand one row at a time to bound the stack.
        #[cfg(feature = "alloc")]
        let matrix = expand_matrix::<L>(arith, &private.rho, K)?;
        #[cfg(not(feature = "alloc"))]
        let mut scratch = [[const { Poly::zero() }; L]];
        let mut w = [const { Poly::zero() }; K];
        let mut y = [const { Poly::zero() }; L];
        let mut z = [const { Poly::zero() }; L];
        // The high digits of the commitment until the hints replace them.
        let mut hints = WideZeroizing::new([[0u8; N]; K]);
        let mut commitment = Zeroizing::new([0u8; C]);
        let mut c = Poly::zero();
        let mut cs2 = Poly::zero();
        let mut ct0 = Poly::zero();
        for attempt in 0..MAX_SIGN_ATTEMPTS {
            let mut hashed = Sponge::<RATE_256, ROUNDS_FULL>::new();
            hashed.absorb(&mu[..]);
            mask_vector(arith, &mut y, &rho_prime, attempt * L as u16);
            for (y, z) in y.iter().zip(&mut z) {
                for (z, &y) in z.0.iter_mut().zip(&y.0) {
                    *z = nonnegative(y);
                }
                arith.forward(z);
            }
            for (i, (w, digits)) in w.iter_mut().zip(hints.iter_mut()).enumerate() {
                #[cfg(feature = "alloc")]
                let row = &matrix[i];
                #[cfg(not(feature = "alloc"))]
                let row = {
                    matrix_rows(arith, &mut scratch, &private.rho, i, None);
                    &scratch[0]
                };
                arith.row_product(w, row, &z, None);
                arith.inverse_product(w);
                let mut packed = WideZeroizing::new([0; HIGH_POLY_BYTES]);
                arith.vectorize(|| split_commitment(&mut packed, digits, w));
                hashed.absorb(&packed[..]);
            }
            hashed.pad(DOMAIN_SHAKE);
            hashed.squeeze(&mut commitment[..]);
            challenge(arith, &mut c, &commitment[..], TAU);
            arith.forward(&mut c);

            // No coefficient of c*s1 or c*s2 exceeds BETA, so those are exact.
            // Accumulate every rejection condition before testing whether to
            // repeat. The number of attempts can vary as specified by FIPS 204.
            let mut reject = 0;
            for ((z, y), s1) in z.iter_mut().zip(&y).zip(&private.s1) {
                arith.product(z, &c, s1);
                reject |= arith.vectorize(|| {
                    let mut reject = 0;
                    for (z, &y) in z.0.iter_mut().zip(&y.0) {
                        *z += y;
                        reject |= (GAMMA1 - Self::BETA - 1 - z.abs()) >> 31;
                    }
                    reject
                });
            }
            let mut weight = 0;
            for (((w, s2), t0), hint) in w
                .iter()
                .zip(&private.s2)
                .zip(&private.t0)
                .zip(hints.iter_mut())
            {
                arith.product(&mut cs2, &c, s2);
                arith.product(&mut ct0, &c, t0);
                let (row_reject, row_weight) =
                    arith.vectorize(|| make_hints(hint, w, &cs2, &ct0, Self::BETA));
                reject |= row_reject;
                weight += row_weight;
            }
            if (reject | ((OMEGA as i32 - weight) >> 31)) == 0 {
                signature[..C].copy_from_slice(&commitment[..]);
                let (responses, hints_out) = signature[C..].split_at_mut(L * RESPONSE_POLY_BYTES);
                for (out, z) in responses
                    .as_chunks_mut::<RESPONSE_POLY_BYTES>()
                    .0
                    .iter_mut()
                    .zip(&z)
                {
                    pack::<20, 2, 5>(out, z, |x| GAMMA1 - x);
                }
                let (indices, stops) = hints_out.split_at_mut(OMEGA);
                pack_hints(indices, stops, &hints);
                return Ok(());
            }
        }
        Err(Error::invalid_state(ErrorContext::Signature))
    }

    /// Decodes a response polynomial and checks its FIPS 204 norm bound.
    fn decode_response(arith: Arith, poly: &mut Poly, bytes: &[u8; RESPONSE_POLY_BYTES]) -> bool {
        arith.unpack20(poly, bytes);
        let reject = arith.vectorize(|| {
            let mut reject = 0;
            for x in &mut poly.0 {
                let z = GAMMA1 - *x;
                reject |= (GAMMA1 - Self::BETA - 1 - z.abs()) >> 31;
                *x = nonnegative(z);
            }
            reject
        });
        reject == 0
    }

    /// The commitment that a signature reproduces, from the response `z` and
    /// the challenge `c` in the NTT domain: replaces the packed hints in
    /// `high_rows` by the packed high digits of A*z - c*t1*2^d. Expands `R`
    /// rows of the matrix at a time, taking `key_hash` along.
    fn commitment_rows<const R: usize>(
        arith: Arith,
        rho: &[u8; 32],
        encoded_t1: &[u8],
        c: &Poly,
        z: &[Poly; L],
        high_rows: &mut [[u8; HIGH_POLY_BYTES]; K],
        key_hash: &mut Chain<'_, RATE_256>,
    ) {
        assert!(K.is_multiple_of(R));
        let mut t1 = Poly::zero();
        let mut w = Poly::zero();
        let mut rows = [const { [const { Poly::zero() }; L] }; R];
        for (i, (encoded, hints)) in encoded_t1
            .chunks_exact(R * PUBLIC_POLY_BYTES)
            .zip(high_rows.as_chunks_mut::<R>().0)
            .enumerate()
        {
            matrix_rows(arith, &mut rows, rho, R * i, Some(&mut *key_hash));
            for ((row, encoded), hint) in rows
                .iter()
                .zip(encoded.as_chunks::<PUBLIC_POLY_BYTES>().0)
                .zip(hints)
            {
                unpack::<10, 4, 5>(&mut t1, encoded, |x| x << D);
                arith.forward(&mut t1);
                arith.row_product(&mut w, row, z, Some((c, &t1)));
                arith.inverse_product(&mut w);
                arith.vectorize(|| use_hints(hint, &w));
            }
        }
    }

    /// Pure ML-DSA.Verify and Verify_internal (FIPS 204 Algorithms 3 and 8).
    pub(crate) fn verify<const PK: usize, const SIG: usize>(
        public_key: &[u8; PK],
        message: &[u8],
        context: &[u8],
        signature: &[u8; SIG],
    ) -> bool {
        Self::verify_with(Arith::detect(), public_key, message, context, signature)
    }

    fn verify_with<const PK: usize, const SIG: usize>(
        arith: Arith,
        public_key: &[u8; PK],
        message: &[u8],
        context: &[u8],
        signature: &[u8; SIG],
    ) -> bool {
        const { assert!(PK == Self::PK_LEN && SIG == Self::SIG_LEN) };
        let (commitment, rest) = signature.split_at(C);
        let (response, hints) = rest.split_at(L * RESPONSE_POLY_BYTES);
        let (indices, stops) = hints.split_at(OMEGA);
        let Some(mut high_rows) = unpack_hints::<K>(indices, stops) else {
            return false;
        };

        let mut z = [const { Poly::zero() }; L];
        for (out, bytes) in z
            .iter_mut()
            .zip(response.as_chunks::<RESPONSE_POLY_BYTES>().0)
        {
            if !Self::decode_response(arith, out, bytes) {
                return false;
            }
            arith.forward(out);
        }
        let mut c = Poly::zero();
        public_challenge(&mut c, commitment, TAU);
        arith.forward(&mut c);
        let (rho, encoded_t1) = public_key.split_first_chunk::<32>().expect("rho");
        // Hash the public key alongside the independent matrix streams.
        // The expected number of permutation steps is only a scheduling hint.
        let parts = [&public_key[..]];
        let mut key_hash =
            Chain::<RATE_256>::new(DOMAIN_SHAKE, &parts, K * (3 * N).div_ceil(RATE_128));
        #[cfg(feature = "alloc")]
        let three_rows = sampling::three_rows::<L>();
        #[cfg(not(feature = "alloc"))]
        let three_rows = false;
        let commitment_rows = if three_rows {
            Self::commitment_rows::<3>
        } else {
            Self::commitment_rows::<1>
        };
        commitment_rows(
            arith,
            rho,
            encoded_t1,
            &c,
            &z,
            &mut high_rows,
            &mut key_hash,
        );

        let mut tr = Zeroizing::new([0; 64]);
        key_hash.finish(&mut tr[..]);
        let mut mu = Zeroizing::new([0; 64]);
        message_digest(&mut mu, &tr, message, context);
        let mut expected = WideZeroizing::new([0; C]);
        hash::<RATE_256>(
            &mut expected[..],
            DOMAIN_SHAKE,
            &[&mu[..], high_rows.as_flattened()],
        );
        ct_eq_bytes(commitment, &expected[..])
    }
}

#[cfg(all(
    test,
    feature = "nightly",
    feature = "std",
    not(target_family = "wasm")
))]
mod bench;

#[cfg(test)]
mod tests;
