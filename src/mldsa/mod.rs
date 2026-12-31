//! ML-DSA-65 and ML-DSA-87, using the Pure ML-DSA interface in FIPS 204.
//! Polynomial code is shared across parameter sets. Unlike ML-KEM, which
//! uses q=3329, these polynomials need 32-bit coefficients and 64-bit products.

mod arith;
#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
mod mldsa_neon;
#[cfg(target_arch = "x86_64")]
mod mldsa_x86_64;
mod sampling;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use self::arith::{Arith, N, Poly, Q, add, centered, nonnegative, sub};
use self::sampling::{challenge, mask_vector, matrix_row, public_challenge, secret_vector};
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
// 128/alpha on the rounded input. The 16th high digit maps back to zero.
#[inline(always)]
fn decompose(x: i32) -> (i32, i32) {
    let high = (((((x + 127) >> 7) * 1025) + (1 << 21)) >> 22) & 15;
    (high, centered(sub(x, high * (2 * GAMMA2))))
}

fn message_digest(out: &mut [u8; 64], tr: &[u8; 64], message: &[u8], context: &[u8]) {
    hash::<RATE_256>(
        out,
        DOMAIN_SHAKE,
        &[tr, &[0, context.len() as u8], context, message],
    );
}

fn absorb_high(sponge: &mut Sponge<RATE_256, ROUNDS_FULL>, poly: &Poly, high: impl Fn(i32) -> i32) {
    let mut bytes = WideZeroizing::new([0; HIGH_POLY_BYTES]);
    pack::<4, 2, 1>(&mut bytes[..], poly, high);
    sponge.absorb(&bytes[..]);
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
    for (i, row) in matrix.iter_mut().enumerate() {
        matrix_row(arith, row, rho, i, None);
    }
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

        let (prefix, encoded_rows) = public_key.split_at_mut(32);
        prefix.copy_from_slice(rho);
        let mut tr = Sponge::<RATE_256, ROUNDS_FULL>::new();
        let mut previous: &[u8] = prefix;
        let mut t1 = Poly::zero();
        let mut row = [const { Poly::zero() }; L];
        for (i, ((s2, t0), encoded)) in private
            .s2
            .iter_mut()
            .zip(&mut private.t0)
            .zip(encoded_rows.as_chunks_mut::<PUBLIC_POLY_BYTES>().0)
            .enumerate()
        {
            // Hash each completed public row alongside expansion of the next.
            tr.absorb_alongside(previous, |companion| {
                matrix_row(arith, &mut row, rho, i, Some(companion))
            });
            arith.row_product(&mut t1, &row, &private.s1, None);
            arith.inverse_product(&mut t1);
            for ((high, low), &noise) in t1.0.iter_mut().zip(&mut t0.0).zip(&s2.0) {
                let t = add(*high, noise);
                *high = (t + (1 << (D - 1)) - 1) >> D;
                *low = nonnegative(t - (*high << D));
            }
            pack::<10, 4, 5>(encoded, &t1, |x| x);
            previous = encoded;
            arith.forward(t0);
            arith.forward(s2);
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
        let mut scratch = [const { Poly::zero() }; L];
        let mut w = [const { Poly::zero() }; K];
        let mut y = [const { Poly::zero() }; L];
        let mut z = [const { Poly::zero() }; L];
        let mut hints = WideZeroizing::new([[0u8; N]; K]);
        let mut commitment = Zeroizing::new([0u8; C]);
        let mut c = Poly::zero();
        let mut cs2 = Poly::zero();
        let mut ct0 = Poly::zero();
        for attempt in 0..MAX_SIGN_ATTEMPTS {
            let mut hashed = Sponge::new();
            hashed.absorb(&mu[..]);
            mask_vector(&mut y, &rho_prime, attempt * L as u16);
            for (y, z) in y.iter().zip(&mut z) {
                z.0.copy_from_slice(&y.0);
                arith.forward(z);
            }
            for (i, w) in w.iter_mut().enumerate() {
                #[cfg(feature = "alloc")]
                let row = &matrix[i];
                #[cfg(not(feature = "alloc"))]
                let row = {
                    matrix_row(arith, &mut scratch, &private.rho, i, None);
                    &scratch
                };
                arith.row_product(w, row, &z, None);
                arith.inverse_product(w);
                absorb_high(&mut hashed, w, |x| decompose(x).0);
            }
            hashed.pad(DOMAIN_SHAKE);
            hashed.squeeze(&mut commitment[..]);
            challenge(arith, &mut c, &commitment[..], TAU);
            arith.forward(&mut c);

            // Accumulate every rejection condition before testing whether to
            // repeat. The number of attempts can vary as specified by FIPS 204.
            let mut reject = 0;
            for ((z, y), s1) in z.iter_mut().zip(&y).zip(&private.s1) {
                arith.multiply(z, &c, s1);
                arith.inverse_product(z);
                for (z, &y) in z.0.iter_mut().zip(&y.0) {
                    *z = centered(add(*z, y));
                    reject |= (GAMMA1 - Self::BETA - 1 - z.abs()) >> 31;
                }
            }
            let mut weight = 0;
            for (((w, s2), t0), hint) in w
                .iter()
                .zip(&private.s2)
                .zip(&private.t0)
                .zip(hints.iter_mut())
            {
                arith.multiply(&mut cs2, &c, s2);
                arith.multiply(&mut ct0, &c, t0);
                arith.inverse_product(&mut cs2);
                arith.inverse_product(&mut ct0);
                for (((hint, &w), &cs2), &ct0) in hint.iter_mut().zip(&w.0).zip(&cs2.0).zip(&ct0.0)
                {
                    let r = sub(w, cs2);
                    let (high, low) = decompose(r);
                    reject |= (GAMMA2 - Self::BETA - 1 - low.abs()) >> 31;
                    reject |= (GAMMA2 - 1 - centered(ct0).abs()) >> 31;
                    // MakeHint(-ct0, r + ct0).
                    let diff = high ^ decompose(add(r, ct0)).0;
                    *hint = (((diff | -diff) >> 31) & 1) as u8;
                    weight += i32::from(*hint);
                }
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
    fn decode_response(poly: &mut Poly, bytes: &[u8; RESPONSE_POLY_BYTES]) -> bool {
        unpack::<20, 2, 5>(poly, bytes, |x| GAMMA1 - x);
        for x in &mut poly.0 {
            if x.abs() >= GAMMA1 - Self::BETA {
                return false;
            }
            *x = nonnegative(*x);
        }
        true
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
            if !Self::decode_response(out, bytes) {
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
        let mut t1 = Poly::zero();
        let mut w = Poly::zero();
        let mut row = [const { Poly::zero() }; L];
        for (i, (encoded, hint)) in encoded_t1
            .as_chunks::<PUBLIC_POLY_BYTES>()
            .0
            .iter()
            .zip(high_rows.iter_mut())
            .enumerate()
        {
            unpack::<10, 4, 5>(&mut t1, encoded, |x| x << D);
            arith.forward(&mut t1);
            matrix_row(arith, &mut row, rho, i, Some(&mut key_hash));
            arith.row_product(&mut w, &row, &z, Some((&c, &t1)));
            arith.inverse_product(&mut w);
            for (byte, &[a, b]) in hint.iter_mut().zip(w.0.as_chunks::<2>().0) {
                let digit = |w, h: u8| {
                    let (high, low) = decompose(w);
                    ((high + i32::from(h) * if low > 0 { 1 } else { -1 }) & 15) as u8
                };
                *byte = digit(a, *byte & 1) | (digit(b, *byte >> 4) << 4);
            }
        }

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
