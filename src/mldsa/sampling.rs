//! FIPS 204 matrix, secret, mask, and challenge sampling.

use zeroize::Zeroizing;

use super::arith::{Arith, N, Poly, nonnegative};
use super::compact::{compact, from_planes, shl, shr, to_planes};
use crate::constant_time::ct_mask;
#[cfg(feature = "alloc")]
use crate::keccak::batch_lanes;
use crate::keccak::{Companion, DOMAIN_SHAKE, ParSponge, RATE_128, RATE_256, ROUNDS_FULL, Sponge};
use crate::utils::WideZeroizing;

fn start_shake256(sponge: &mut Sponge<RATE_256, ROUNDS_FULL>, parts: &[&[u8]]) {
    for part in parts {
        sponge.absorb(part);
    }
    sponge.pad(DOMAIN_SHAKE);
}

/// Whether [`matrix_rows`] and a companion fill the multi-state permutations
/// with three rows at a time but not with one: the case for five columns and
/// four or eight states to a permutation. The rows are only as few as they
/// are to bound the stack, so allocation-free builds never expand three.
#[cfg(feature = "alloc")]
pub(super) fn three_rows<const L: usize>() -> bool {
    L == 5 && batch_lanes() >= 4
}

/// `R` rows of ExpandA (FIPS 204 Algorithm 32) from row `first` on, using
/// parallel public SHAKE128 streams, whose permutations `companion`'s may
/// join. `R` is 1, or 3 for five columns.
pub(super) fn matrix_rows<const L: usize, const R: usize>(
    arith: Arith,
    rows: &mut [[Poly; L]; R],
    rho: &[u8; 32],
    first: usize,
    companion: Option<&mut (dyn Companion + '_)>,
) {
    if let [row] = &mut rows[..] {
        matrix_entries(arith, row, rho, entries(L, L * first), companion);
    } else {
        let polys: &mut [Poly; 15] = rows
            .as_flattened_mut()
            .try_into()
            .expect("three rows of five");
        matrix_entries(arith, polys, rho, entries(L, L * first), companion);
    }
}

/// The columns and rows of `M` consecutive entries of a matrix with
/// `columns` columns.
fn entries<const M: usize>(columns: usize, first: usize) -> [[u8; 2]; M] {
    core::array::from_fn(|i| {
        let entry = first + i;
        [(entry % columns) as u8, (entry / columns) as u8]
    })
}

/// ExpandA for whole rows, the first ones of the matrix. The streams of
/// different rows are independent, so they are sampled in batches of the
/// width that suits the backend's multi-state permutations instead of `L`.
#[cfg(feature = "alloc")]
pub(super) fn sample_matrix<const L: usize>(arith: Arith, rows: &mut [[Poly; L]], rho: &[u8; 32]) {
    fn batches<'a, const M: usize>(
        arith: Arith,
        polys: &'a mut [Poly],
        first: &mut usize,
        columns: usize,
        rho: &[u8; 32],
    ) -> &'a mut [Poly] {
        let (batches, rest) = polys.as_chunks_mut::<M>();
        for batch in batches {
            matrix_entries(arith, batch, rho, entries(columns, *first), None);
            *first += M;
        }
        rest
    }
    let first = &mut 0;
    let mut rest = rows.as_flattened_mut();
    if batch_lanes() == 3 {
        rest = batches::<6>(arith, rest, first, L, rho);
    }
    rest = batches::<8>(arith, rest, first, L, rho);
    rest = batches::<6>(arith, rest, first, L, rho);
    rest = batches::<2>(arith, rest, first, L, rho);
    batches::<1>(arith, rest, first, L, rho);
}

/// Samples the listed entries of the matrix, each given by its column and
/// row.
fn matrix_entries<const M: usize>(
    arith: Arith,
    polys: &mut [Poly; M],
    rho: &[u8; 32],
    entries: [[u8; 2]; M],
    mut companion: Option<&mut (dyn Companion + '_)>,
) {
    let mut sponge = ParSponge::<RATE_128, ROUNDS_FULL, M>::new();
    sponge.absorb([rho; M]);
    sponge.absorb(entries.each_ref().map(|index| &index[..]));
    sponge.pad_with(DOMAIN_SHAKE, companion.as_deref_mut());

    let mut filled = [0; M];
    let mut blocks = [[0u8; RATE_128]; M];
    while filled.iter().any(|&n| n < N) {
        sponge.squeeze_blocks(&mut blocks, companion.as_deref_mut());
        for ((poly, filled), block) in polys.iter_mut().zip(&mut filled).zip(&blocks) {
            *filled += arith.sample_matrix_block(&mut poly.0[*filled..], block);
        }
    }
}

#[inline(always)]
fn bounded_value(nibble: i32, eta: i32) -> i32 {
    if eta == 2 {
        eta - (nibble - 5 * ((13 * nibble) >> 6))
    } else {
        eta - nibble
    }
}

/// The coefficients from the first [`N`] acceptable nibbles of `bytes`, in
/// order and low nibble first; fewer if there are not as many. Returns the
/// number of acceptable nibbles. Below 9 for `eta = 4` and 15 for `eta =
/// 2`, a nibble is acceptable.
#[inline(always)]
fn select_secrets<const B: usize>(poly: &mut Poly, bytes: &[[u8; 32]; B], eta: i32) -> usize {
    let mut words = Zeroizing::new([[0u64; 4]; B]);
    for (word, bytes) in words
        .as_flattened_mut()
        .iter_mut()
        .zip(bytes.as_flattened().as_chunks().0)
    {
        *word = u64::from_le_bytes(*bytes);
    }
    let mut planes = Zeroizing::new([[0; B]; 4]);
    to_planes(&mut planes, &mut words);
    let mut accepted = Zeroizing::new([0; B]);
    for (b, accepted) in accepted.iter_mut().enumerate() {
        let (p0, p1, p2, p3) = (planes[0][b], planes[1][b], planes[2][b], planes[3][b]);
        *accepted = if eta == 2 {
            !(p0 & p1 & p2 & p3)
        } else {
            !(p3 & (p0 | p1 | p2))
        };
    }
    let mut selected = Zeroizing::new([[0; N / 64]; 4]);
    let count = compact(&mut selected, &mut planes, &mut accepted);
    let mut nibbles = Zeroizing::new([[0; 4]; N / 64]);
    from_planes(&mut nibbles, &selected);
    for (out, &word) in poly
        .0
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(nibbles.as_flattened())
    {
        let (low, high) = out.split_at_mut(8);
        for (half, out) in [(word as u32, low), (((word >> 32) as u32), high)] {
            for (i, x) in out.iter_mut().enumerate() {
                let nibble = (half >> (4 * i)) & 15;
                *x = nonnegative(bounded_value(nibble as i32, eta));
            }
        }
    }
    count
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
        secret_vector_with_budget::<8, M>(arith, polys, rho_prime, base, eta);
    } else {
        secret_vector_with_budget::<16, M>(arith, polys, rho_prime, base, eta);
    }
}

/// `B` is the number of 64-candidate blocks in the budget.
fn secret_vector_with_budget<const B: usize, const M: usize>(
    arith: Arith,
    polys: &mut [Poly; M],
    rho_prime: &[u8; 64],
    base: u16,
    eta: i32,
) {
    const { assert!(64 * B >= N) };
    let mut sponge = ParSponge::<RATE_256, ROUNDS_FULL, M>::new();
    start_indexed(&mut sponge, rho_prime, base);
    let mut blocks = WideZeroizing::new([[[0u8; 32]; B]; M]);
    let mut counts = Zeroizing::new([0usize; M]);
    sponge.squeeze(blocks.each_mut().map(|b| b.as_flattened_mut()));
    let limit = if eta == 2 { 15 } else { 9 };
    for ((poly, bytes), filled) in polys.iter_mut().zip(blocks.iter()).zip(counts.iter_mut()) {
        *filled = arith.vectorize(|| select_secrets(poly, bytes, eta));
    }
    while counts.iter().any(|&n| n < N) {
        sponge.squeeze(blocks.each_mut().map(|b| b.as_flattened_mut()));
        for ((poly, bytes), filled) in polys.iter_mut().zip(blocks.iter()).zip(counts.iter_mut()) {
            for &byte in bytes.as_flattened() {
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

/// ExpandMask (FIPS 204 Algorithm 34), with centered coefficients. Both
/// supported sets use 20-bit values.
pub(super) fn mask_vector<const L: usize>(
    arith: Arith,
    polys: &mut [Poly; L],
    rho_prime: &[u8; 64],
    base: u16,
) {
    let mut sponge = ParSponge::<RATE_256, ROUNDS_FULL, L>::new();
    start_indexed(&mut sponge, rho_prime, base);
    let mut packed = WideZeroizing::new([[0; N * 20 / 8]; L]);
    sponge.squeeze(packed.each_mut().map(|p| &mut p[..]));
    for (poly, bytes) in polys.iter_mut().zip(packed.iter()) {
        arith.unpack20(poly, bytes);
        arith.vectorize(|| {
            for x in &mut poly.0 {
                *x = super::GAMMA1 - *x;
            }
        });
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
    challenge_with_budget::<4>(arith, poly, seed, tau);
}

/// `B` is the number of 64-candidate blocks in the budget.
fn challenge_with_budget<const B: usize>(arith: Arith, poly: &mut Poly, seed: &[u8], tau: usize) {
    let mut sponge = Sponge::new();
    start_shake256(&mut sponge, &[seed]);
    let mut signs = Zeroizing::new([0u8; 8]);
    let mut bytes = WideZeroizing::new([[0u8; 64]; B]);
    sponge.squeeze(&mut signs[..]);
    sponge.squeeze(bytes.as_flattened_mut());

    // Coefficient `position` is the next to be inserted, and a candidate is
    // acceptable if it is no larger. Once all are inserted every candidate
    // is marked; only the first `tau` marks are used.
    let mut position = (N - tau) as i32;
    let mut accepted = Zeroizing::new([0u64; B]);
    for (accepted, bytes) in accepted.iter_mut().zip(bytes.iter()) {
        for (i, &byte) in bytes.iter().enumerate() {
            let take = ((i32::from(byte) - position - 1) >> 31) & 1;
            *accepted |= (take as u64) << i;
            position += take;
        }
    }
    let mut chosen = Zeroizing::new([0u8; 64]);
    arith.vectorize(|| select_bytes(&mut chosen, &bytes, &mut accepted));
    // At least 197/256 of candidates are accepted while there is space.
    // Exhausting the production buffer before 60 accepts is below 2^-240.
    if position < N as i32 {
        let mut filled = position as usize - (N - tau);
        while filled < tau {
            let byte = &mut bytes.as_flattened_mut()[..1];
            sponge.squeeze(byte);
            if usize::from(byte[0]) <= N - tau + filled {
                chosen[filled] = byte[0];
                filled += 1;
            }
        }
    }
    arith.vectorize(|| insert_challenge(poly, &chosen[..tau], u64::from_le_bytes(*signs)));
}

/// The first 64 bytes that are marked in `accepted`.
#[inline(always)]
fn select_bytes<const B: usize>(
    chosen: &mut [u8; 64],
    bytes: &[[u8; 64]; B],
    accepted: &mut [u64; B],
) {
    let mut words = Zeroizing::new([[0u64; 8]; B]);
    for (word, bytes) in words
        .as_flattened_mut()
        .iter_mut()
        .zip(bytes.as_flattened().as_chunks().0)
    {
        *word = u64::from_le_bytes(*bytes);
    }
    let mut planes = Zeroizing::new([[0; B]; 8]);
    to_planes(&mut planes, &mut words);
    let mut selected = Zeroizing::new([[0; 1]; 8]);
    compact(&mut selected, &mut planes, accepted);
    let mut words = Zeroizing::new([[0; 8]; 1]);
    from_planes(&mut words, &selected);
    for (bytes, word) in chosen.as_chunks_mut().0.iter_mut().zip(&words[0]) {
        *bytes = word.to_le_bytes();
    }
}

/// The insertions of SampleInBall for the accepted candidates `chosen`, one
/// for each of the last coefficients, with the signs from the low bits of
/// `signs` on.
#[inline(always)]
fn insert_challenge(poly: &mut Poly, chosen: &[u8], mut signs: u64) {
    // Two bit planes encode the ternary coefficients. Visit every word at b;
    // only the bit shift is secret. Index i is public and was zero before
    // this insertion. OR-ing the displaced bit also handles b == i.
    let mut present = Zeroizing::new([0u64; N / 64]);
    let mut negative = Zeroizing::new([0u64; N / 64]);
    for (i, &b) in (N - chosen.len()..).zip(chosen) {
        let shift = u32::from(b & 63);
        // Masks for the two bits of b that choose its word.
        let [low, high] = [ct_mask((b >> 6) & 1), ct_mask(b >> 7)];
        let (bit, sign) = (shl(1, shift), shl(signs & 1, shift));
        signs >>= 1;
        let (mut old_present, mut old_negative) = (0, 0);
        for (w, (p, n)) in present.iter_mut().zip(&mut *negative).enumerate() {
            // All ones for the word of b.
            let hit = if w & 1 == 1 { low } else { !low } & if w & 2 == 2 { high } else { !high };
            let (bit, sign) = (hit & bit, hit & sign);
            old_present |= *p & bit;
            old_negative |= *n & bit;
            *p |= bit;
            *n = (*n & !bit) | sign;
        }
        present[i / 64] |= shr(old_present, shift) << (i % 64);
        negative[i / 64] |= shr(old_negative, shift) << (i % 64);
    }
    for ((out, &present), &negative) in poly
        .0
        .as_chunks_mut::<64>()
        .0
        .iter_mut()
        .zip(&*present)
        .zip(&*negative)
    {
        for (half, out) in out.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            let present = (present >> (32 * half)) as u32;
            let negative = (negative >> (32 * half)) as u32;
            for (i, x) in out.iter_mut().enumerate() {
                let (present, negative) = ((present >> i) & 1, (negative >> i) & 1);
                *x = nonnegative(present as i32 - 2 * negative as i32);
            }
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
    fn short_prefix_preserves_secret_sample_order() {
        let seed = [0xab; 64];
        fn check<const B: usize>(seed: &[u8; 64], base: u16, eta: i32, refill: [bool; 3]) {
            for (arith, j) in Arith::all()
                .into_iter()
                .flat_map(|arith| [0, 1, 2].map(|j| (arith, j)))
            {
                let mut polys = [const { Poly::zero() }; 3];
                secret_vector_with_budget::<B, 3>(arith, &mut polys, seed, base, eta);
                let poly = &polys[j];
                let nonce = (base + j as u16).to_le_bytes();
                let mut stream = [0; 1024];
                hash::<RATE_256>(&mut stream, DOMAIN_SHAKE, &[seed, &nonce]);
                let limit = if eta == 2 { 15 } else { 9 };
                let accepted = stream[..32 * B]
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
            check::<4>(&seed, 255, eta, [true; 3]);
        }
        // Only the middle lane refills: its neighbors already have 289 and
        // 294 accepted samples whereas nonce 117 is one short.
        check::<8>(&seed, 116, 4, [false, true, false]);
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
            for arith in Arith::all() {
                let mut poly = Poly::zero();
                // The first block holds fewer acceptable candidates than
                // either parameter set needs.
                challenge_with_budget::<1>(arith, &mut poly, seed, tau);
                assert_eq!(poly.0, expected);
                challenge(arith, &mut poly, seed, tau);
                assert_eq!(poly.0, expected);
            }
        }
    }
}
