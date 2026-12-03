//! FIPS 204 matrix, secret, mask, and challenge sampling.

use zeroize::Zeroizing;

use super::arith::{Arith, N, Poly, nonnegative};
use crate::keccak::{Companion, DOMAIN_SHAKE, ParSponge, RATE_128, RATE_256, ROUNDS_FULL, Sponge};
use crate::utils::{WideZeroizing, ct_eq_u8};

fn start_shake256(sponge: &mut Sponge<RATE_256, ROUNDS_FULL>, parts: &[&[u8]]) {
    for part in parts {
        sponge.absorb(part);
    }
    sponge.pad(DOMAIN_SHAKE);
}

/// ExpandA (FIPS 204 Algorithm 32), using parallel public SHAKE128 streams.
pub(super) fn matrix_row<const L: usize>(
    arith: Arith,
    polys: &mut [Poly; L],
    rho: &[u8; 32],
    row: usize,
    mut companion: Option<&mut dyn Companion>,
) {
    let mut sponge = ParSponge::<RATE_128, ROUNDS_FULL, L>::new();
    let coordinates: [[u8; 2]; L] = core::array::from_fn(|i| [i as u8, row as u8]);
    sponge.absorb([rho; L]);
    sponge.absorb(coordinates.each_ref().map(|index| &index[..]));
    sponge.pad_with(DOMAIN_SHAKE, companion.as_deref_mut());

    let mut filled = [0; L];
    let mut blocks = [[0u8; RATE_128]; L];
    while filled.iter().any(|&n| n < N) {
        sponge.squeeze_blocks(&mut blocks, companion.as_deref_mut());
        for ((poly, filled), block) in polys.iter_mut().zip(&mut filled).zip(&blocks) {
            *filled += arith.sample_matrix_block(&mut poly.0[*filled..], block);
        }
    }
}

/// Route each survivor left by the number of preceding rejections, least
/// significant bit first. Its distance and payload share a 16-bit word.
/// Rejections have no route. Return the count: slots beyond it need not
/// carry a marker after the last pass.
fn compact<const BITS: i32>(arith: Arith, keys: &mut [u16]) -> usize {
    let skipped = arith.prepare_routes::<BITS>(keys);
    let mut step = 1;
    let mut bit = BITS;
    while step < keys.len() {
        // After each pass, a survivor's position is its final rank plus the
        // unprocessed high bits of its distance. Both terms are monotone
        // (rank strictly so): no two survivors ever land in the same slot.
        // Scan forwards so the source `step` slots ahead is still intact.
        let mask = |key: u16| 0u16.wrapping_sub((key >> bit) & 1);
        let end = keys.len() - step;
        for i in 0..end {
            let a = keys[i];
            let b = keys[i + step];
            let stay = a & !mask(a);
            keys[i] = stay ^ ((b ^ stay) & mask(b));
        }
        for a in &mut keys[end..] {
            *a &= !mask(*a);
        }
        step *= 2;
        bit += 1;
    }
    keys.len() - usize::from(skipped)
}

#[inline(always)]
fn bounded_value(nibble: i32, eta: i32) -> i32 {
    if eta == 2 {
        eta - (nibble - 5 * ((13 * nibble) >> 6))
    } else {
        eta - nibble
    }
}

fn start_indexed<const M: usize>(
    sponge: &mut ParSponge<RATE_256, ROUNDS_FULL, M>,
    seed: &[u8; 64],
    base: u16,
) {
    let indices: [[u8; 2]; M] = core::array::from_fn(|j| (base + j as u16).to_le_bytes());
    sponge.absorb([seed; M]);
    sponge.absorb(indices.each_ref().map(|index| &index[..]));
    sponge.pad_lanes([DOMAIN_SHAKE; M]);
}

/// ExpandS (FIPS 204 Algorithm 33). In the usual path each secret polynomial
/// consumes a fixed budget and uses fixed addresses. The continuation handles
/// the tail of the rejection distribution without changing the output for
/// any seed. At eta=4 a candidate is accepted with probability 9/16 and
/// exhausting 1024 candidates before accepting 256 is below 2^-280. At
/// eta=2 the acceptance probability is 15/16 and 512 candidates suffice
/// for a tail probability below 2^-540.
pub(super) fn secret_vector<const M: usize>(
    arith: Arith,
    polys: &mut [Poly; M],
    rho_prime: &[u8; 64],
    base: u16,
    eta: i32,
) {
    if eta == 2 {
        secret_vector_with_budget::<256, 512, M>(arith, polys, rho_prime, base, eta);
    } else {
        secret_vector_with_budget::<512, 1024, M>(arith, polys, rho_prime, base, eta);
    }
}

fn secret_vector_with_budget<const BYTES: usize, const KEYS: usize, const M: usize>(
    arith: Arith,
    polys: &mut [Poly; M],
    rho_prime: &[u8; 64],
    base: u16,
    eta: i32,
) {
    const { assert!(KEYS == 2 * BYTES && KEYS >= N && KEYS.is_power_of_two() && KEYS <= 1 << 12) };
    let mut sponge = ParSponge::<RATE_256, ROUNDS_FULL, M>::new();
    start_indexed(&mut sponge, rho_prime, base);
    let mut blocks = WideZeroizing::new([[0u8; BYTES]; M]);
    let mut counts = Zeroizing::new([0usize; M]);
    let mut keys = Zeroizing::new([0; KEYS]);
    sponge.squeeze(blocks.each_mut().map(|b| &mut b[..]));
    let limit = if eta == 2 { 15 } else { 9 };
    for ((poly, bytes), filled) in polys.iter_mut().zip(blocks.iter()).zip(counts.iter_mut()) {
        // Each SHAKE byte produces two adjacent candidates, low nibble first.
        // Split by byte so both shifts and the two output positions are fixed.
        for (pair, &byte) in keys.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
            let candidate = |nibble: u8| {
                let invalid = (limit - 1 - i32::from(nibble)) >> 31;
                u16::from(nibble) | invalid as u16
            };
            *pair = [candidate(byte & 15), candidate(byte >> 4)];
        }
        *filled = compact::<4>(arith, &mut keys[..]);
        for (out, &key) in poly.0.iter_mut().zip(keys.iter()) {
            *out = nonnegative(bounded_value(i32::from(key & 15), eta));
        }
    }
    while counts.iter().any(|&n| n < N) {
        sponge.squeeze(blocks.each_mut().map(|b| &mut b[..]));
        for ((poly, bytes), filled) in polys.iter_mut().zip(blocks.iter()).zip(counts.iter_mut()) {
            for &byte in bytes {
                if *filled >= N {
                    break;
                }
                for shift in [0, 4] {
                    let nibble = i32::from((byte >> shift) & 15);
                    if *filled < N && nibble < limit {
                        poly.0[*filled] = nonnegative(bounded_value(nibble, eta));
                        *filled += 1;
                    }
                }
            }
        }
    }
}

/// ExpandMask (FIPS 204 Algorithm 34). Both supported sets use 20-bit values.
pub(super) fn mask_vector<const L: usize>(polys: &mut [Poly; L], rho_prime: &[u8; 64], base: u16) {
    let mut sponge = ParSponge::<RATE_256, ROUNDS_FULL, L>::new();
    start_indexed(&mut sponge, rho_prime, base);
    let mut packed = WideZeroizing::new([[0; N * 20 / 8]; L]);
    sponge.squeeze(packed.each_mut().map(|p| &mut p[..]));
    for (poly, bytes) in polys.iter_mut().zip(packed.iter()) {
        super::unpack::<20, 2, 5>(poly, bytes, |x| nonnegative(super::GAMMA1 - x));
    }
}

/// SampleInBall for verification only. Its indices depend on the received
/// commitment, not on a signing secret or a rejected signing attempt.
pub(super) fn public_challenge(poly: &mut Poly, commitment: &[u8], tau: usize) {
    let mut sponge = Sponge::new();
    start_shake256(&mut sponge, &[commitment]);
    let mut block = WideZeroizing::new([0; RATE_256]);
    sponge.squeeze(&mut block[..]);
    let (signs, candidates) = block.split_first_chunk::<8>().expect("SHAKE256 rate");
    let mut signs = u64::from_le_bytes(*signs);
    let mut candidates = candidates.iter();
    poly.0.fill(0);
    for i in N - tau..N {
        let b = loop {
            if let Some(&b) = candidates.find(|&&b| usize::from(b) <= i) {
                break usize::from(b);
            }
            sponge.squeeze(&mut block[..]);
            candidates = block.iter();
        };
        poly.0[i] = poly.0[b];
        poly.0[b] = nonnegative(1 - 2 * (signs & 1) as i32);
        signs >>= 1;
    }
}

/// SampleInBall (FIPS 204 Algorithm 29). Rejected signing attempts also use
/// this path. The network selects the first acceptable candidates in order,
/// then a masked scan performs each insertion without indexing by a candidate.
pub(super) fn challenge(arith: Arith, poly: &mut Poly, seed: &[u8], tau: usize) {
    challenge_with_budget::<N>(arith, poly, seed, tau);
}

fn challenge_with_budget<const BYTES: usize>(
    arith: Arith,
    poly: &mut Poly,
    seed: &[u8],
    tau: usize,
) {
    const { assert!(BYTES >= 8 && BYTES <= N && BYTES.is_power_of_two()) };
    let mut sponge = Sponge::new();
    start_shake256(&mut sponge, &[seed]);
    let mut signs = Zeroizing::new([0u8; 8]);
    let mut bytes = WideZeroizing::new([0u8; BYTES]);
    let mut keys = Zeroizing::new([0; N]);
    sponge.squeeze(&mut signs[..]);
    sponge.squeeze(&mut bytes[..]);

    let mut position = (N - tau) as i32;
    for (&byte, key) in bytes.iter().zip(keys.iter_mut()) {
        let b = i32::from(byte);
        let take = ((b - position - 1) >> 31) & ((position - N as i32) >> 31);
        *key = u16::from(byte) | !take as u16;
        position -= take;
    }
    compact::<8>(arith, &mut keys[..BYTES]);
    // At least 197/256 of candidates are accepted while there is space.
    // Exhausting the production buffer before 60 accepts is below 2^-240.
    if position < N as i32 {
        let mut filled = position as usize - (N - tau);
        while filled < tau {
            sponge.squeeze(&mut bytes[..1]);
            if usize::from(bytes[0]) <= N - tau + filled {
                keys[filled] = u16::from(bytes[0]);
                filled += 1;
            }
        }
    }

    // Two bit planes encode the ternary coefficients. Scan every word at b;
    // only the bit shift is secret. Index i is public and was zero before
    // this insertion. OR-ing the displaced bit also handles b == i.
    const W: usize = usize::BITS as usize;
    let mut planes = Zeroizing::new([[0usize; N / W]; 2]);
    for (index, &key) in keys[..tau].iter().enumerate() {
        let i = N - tau + index;
        let b = key as u8 as usize;
        let bit = 1usize << (b % W);
        let sign = usize::from((signs[index / 8] >> (index % 8)) & 1);
        let [present, negative] = &mut *planes;
        let mut old_present = 0;
        let mut old_negative = 0;
        for (j, (p, n)) in present.iter_mut().zip(&mut *negative).enumerate() {
            let hit = ct_eq_u8(j as u8, (b / W) as u8).unwrap_u8();
            let mask = 0usize.wrapping_sub(usize::from(hit)) & bit;
            old_present |= *p & mask;
            old_negative |= *n & mask;
            *p |= mask;
            *n ^= (*n ^ 0usize.wrapping_sub(sign)) & mask;
        }
        present[i / W] |= (old_present >> (b % W)) << (i % W);
        negative[i / W] |= (old_negative >> (b % W)) << (i % W);
    }
    for ((out, &present), &negative) in poly
        .0
        .as_chunks_mut::<W>()
        .0
        .iter_mut()
        .zip(&planes[0])
        .zip(&planes[1])
    {
        for (j, coefficient) in out.iter_mut().enumerate() {
            *coefficient =
                nonnegative(((present >> j) & 1) as i32 - 2 * ((negative >> j) & 1) as i32);
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::keccak::hash;

    #[test]
    fn compact_preserves_order_across_rejection_patterns() {
        for mask in 0u16..256 {
            // A fully rejected first vector sets a nonzero incoming carry;
            // the third vector observes the carry from every middle mask.
            let accepted = |i: usize| i >= 16 || (i >= 8 && mask & (1 << (i % 8)) == 0);
            let input: [u16; 32] = core::array::from_fn(|i| {
                if accepted(i) {
                    (i % 16) as u16
                } else {
                    u16::MAX
                }
            });
            for arith in [Arith::Soft, Arith::detect()] {
                for src in [&input[8..16], &input[..]] {
                    let mut buf = [0u16; 32];
                    let keys = &mut buf[..src.len()];
                    keys.copy_from_slice(src);
                    let count = compact::<4>(arith, keys);
                    assert!(
                        keys[..count]
                            .iter()
                            .map(|x| x & 15)
                            .eq(src.iter().copied().filter(|&x| x != u16::MAX))
                    );
                }
            }
        }

        // The sole surviving challenge byte has both the maximum 8-bit
        // distance and maximum payload: neither field can serve as a sentinel.
        for arith in [Arith::Soft, Arith::detect()] {
            let mut keys = [u16::MAX; N];
            keys[N - 1] = 255;
            assert_eq!(compact::<8>(arith, &mut keys), 1);
            assert_eq!(keys[0] & 255, 255);
        }
    }

    #[test]
    fn short_prefix_preserves_secret_sample_order() {
        let seed = [0xab; 64];
        fn check<const BYTES: usize, const KEYS: usize>(
            seed: &[u8; 64],
            base: u16,
            eta: i32,
            refill: [bool; 3],
        ) {
            let mut polys = [const { Poly::zero() }; 3];
            secret_vector_with_budget::<BYTES, KEYS, 3>(
                Arith::detect(),
                &mut polys,
                seed,
                base,
                eta,
            );
            for (j, poly) in polys.iter().enumerate() {
                let nonce = (base + j as u16).to_le_bytes();
                let mut stream = [0; 1024];
                hash::<RATE_256>(&mut stream, DOMAIN_SHAKE, &[seed, &nonce]);
                let limit = if eta == 2 { 15 } else { 9 };
                let accepted = stream[..BYTES]
                    .iter()
                    .flat_map(|b| [b & 15, b >> 4])
                    .filter(|&b| b < limit)
                    .count();
                assert_eq!(accepted < N, refill[j], "lane {j}");
                let mut expected = stream
                    .iter()
                    .flat_map(|b| [b & 15, b >> 4])
                    .filter_map(|b| {
                        let b = i32::from(b);
                        match eta {
                            2 if b < 15 => Some(nonnegative(2 - b % 5)),
                            4 if b < 9 => Some(nonnegative(4 - b)),
                            _ => None,
                        }
                    });
                for &coefficient in &poly.0 {
                    assert_eq!(Some(coefficient), expected.next());
                }
            }
        }
        // All lanes continue across the nonce byte boundary for both etas.
        for eta in [2, 4] {
            check::<128, 256>(&seed, 255, eta, [true; 3]);
        }
        // Only the middle lane refills: its neighbors already have 289 and
        // 294 accepted samples whereas nonce 117 is one short.
        check::<256, 512>(&seed, 116, 4, [false, true, false]);
    }

    #[test]
    fn short_prefix_preserves_challenge_insertions() {
        for (seed, tau) in [(&[0x56; 48][..], 49), (&[0x87; 64][..], 60)] {
            let mut stream = [0; 512];
            hash::<RATE_256>(&mut stream, DOMAIN_SHAKE, &[seed]);
            let (signs, candidates) = stream.split_first_chunk::<8>().unwrap();
            let mut signs = u64::from_le_bytes(*signs);
            let mut candidates = candidates.iter().copied().map(usize::from);
            let mut expected = [0; N];
            for i in N - tau..N {
                let b = candidates.find(|&b| b <= i).unwrap();
                expected[i] = expected[b];
                expected[b] = if signs & 1 == 0 {
                    1
                } else {
                    crate::mldsa::arith::Q - 1
                };
                signs >>= 1;
            }
            let mut poly = Poly::zero();
            // Both parameter sets require more than 32 accepted candidates.
            challenge_with_budget::<32>(Arith::detect(), &mut poly, seed, tau);
            assert_eq!(poly.0, expected);
        }
    }
}
