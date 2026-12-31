//! Constant-time selection of the accepted candidates of a random stream.
//!
//! Rejection sampling keeps the candidates that pass a test, in order.
//! Which ones pass is secret here, as are their values, so neither branches
//! nor addresses may depend on them. The candidates are bit-sliced: plane
//! `p` holds bit `p` of every candidate, 64 candidates to a word (a block).
//! [`compact`] squeezes the rejected bits out of each block with the
//! parallel-suffix method of Hacker's Delight (section 7-4, `compress`), six
//! rounds of masks and shifts by public distances, and then ORs each block
//! into the output at the number of candidates accepted before it, visiting
//! every output word. Only shift counts and the masks that choose the output
//! words depend on that number: [`shl`] and [`shr`] take the same time for all
//! counts, and the masks come from [`ct_masks`].
//!
//! All of it is word-wise logic without carries between blocks or planes,
//! which LLVM vectorizes over the blocks.
//!
//! Zeroization: the callers wipe the arrays they pass in, and [`compact`] its
//! arrays of masks and offsets. The other working values are words, not
//! arrays, in inlined functions, and stay in registers and spill slots.
//! (`array::from_fn` and `map` are out of line at opt-level `z` and would
//! return them in memory.)

use zeroize::Zeroizing;

use crate::constant_time::{ct_mask, ct_masks};

/// Whether the target shifts 64-bit words by a variable number of bits with
/// one instruction. Without one the compiler may choose between the halves of
/// the result with a branch on the number.
const NATIVE_SHIFTS: bool = cfg!(any(target_pointer_width = "64", target_family = "wasm"));

/// `x << n` for a secret `n < 64`, in constant time.
#[inline(always)]
pub(super) fn shl(x: u64, n: u32) -> u64 {
    if NATIVE_SHIFTS {
        x << n
    } else {
        shl_halves(x, n)
    }
}

/// `x >> n` for a secret `n < 64`, in constant time.
#[inline(always)]
pub(super) fn shr(x: u64, n: u32) -> u64 {
    if NATIVE_SHIFTS {
        x >> n
    } else {
        shr_halves(x, n)
    }
}

/// [`shl`] with 32-bit shifts.
#[inline(always)]
fn shl_halves(x: u64, n: u32) -> u64 {
    let (low, high) = (x as u32, (x >> 32) as u32);
    // All ones if the low half moves into the high one.
    let far = ct_mask((n >> 5) as u8) as u32;
    let n = n & 31;
    let high = (high << n) | ((low >> 1) >> (31 - n));
    let low = low << n;
    (u64::from((high & !far) | (low & far)) << 32) | u64::from(low & !far)
}

/// [`shr`] with 32-bit shifts.
#[inline(always)]
fn shr_halves(x: u64, n: u32) -> u64 {
    let (low, high) = (x as u32, (x >> 32) as u32);
    // All ones if the high half moves into the low one.
    let far = ct_mask((n >> 5) as u8) as u32;
    let n = n & 31;
    let low = (low >> n) | ((high << 1) << (31 - n));
    let high = high >> n;
    (u64::from(high & !far) << 32) | u64::from((low & !far) | (high & far))
}

/// Exchanges the bits of `x` whose position has bit `i` set and bit `j`
/// clear with those that have it the other way around, for `i < j`: a
/// permutation of the positions' own bits.
#[inline(always)]
fn swap_index_bits<const I: u32, const J: u32>(x: u64) -> u64 {
    let mask = const {
        let mut mask = 0u64;
        let mut position = 0;
        while position < 64 {
            if (position >> I) & 1 == 1 && (position >> J) & 1 == 0 {
                mask |= 1 << position;
            }
            position += 1;
        }
        mask
    };
    let distance = const { (1 << J) - (1 << I) };
    let t = (x ^ (x >> distance)) & mask;
    x ^ t ^ (t << distance)
}

/// Gathers bit `p` of each of the `64 / P` fields of `P` bits in `x` in bits
/// `64 / P * p..64 / P * (p + 1)` of the result.
#[inline(always)]
fn split_fields<const P: usize>(x: u64) -> u64 {
    if P == 4 {
        let x = swap_index_bits::<1, 3>(swap_index_bits::<1, 5>(x));
        swap_index_bits::<0, 2>(swap_index_bits::<0, 4>(x))
    } else {
        let x = swap_index_bits::<1, 4>(swap_index_bits::<0, 3>(x));
        swap_index_bits::<2, 5>(x)
    }
}

/// The inverse of [`split_fields`].
#[inline(always)]
fn join_fields<const P: usize>(x: u64) -> u64 {
    if P == 4 {
        let x = swap_index_bits::<0, 4>(swap_index_bits::<0, 2>(x));
        swap_index_bits::<1, 5>(swap_index_bits::<1, 3>(x))
    } else {
        // The three exchanges are independent and self-inverse.
        split_fields::<P>(x)
    }
}

/// Bits `64 / P * from..` of `x`, moved to bit `64 / P * to`.
#[inline(always)]
fn field<const P: usize>(x: u64, from: usize, to: usize) -> u64 {
    let width = 64 / P;
    ((x >> (width * from)) & ((1 << width) - 1)) << (width * to)
}

/// The bit planes of `64 * B` candidates of `P` bits (4 or 8), stored in
/// order from the low bits of each block's first word on. `words` is used up.
#[inline(always)]
pub(super) fn to_planes<const P: usize, const B: usize>(
    planes: &mut [[u64; B]; P],
    words: &mut [[u64; P]; B],
) {
    const { assert!(P == 4 || P == 8) };
    for (b, words) in words.iter_mut().enumerate() {
        for word in &mut *words {
            *word = split_fields::<P>(*word);
        }
        for (p, plane) in planes.iter_mut().enumerate() {
            plane[b] = (0..P).fold(0, |word, k| word | field::<P>(words[k], p, k));
        }
    }
}

/// The inverse of [`to_planes`].
#[inline(always)]
pub(super) fn from_planes<const P: usize, const B: usize>(
    words: &mut [[u64; P]; B],
    planes: &[[u64; B]; P],
) {
    const { assert!(P == 4 || P == 8) };
    for (b, words) in words.iter_mut().enumerate() {
        for (k, word) in words.iter_mut().enumerate() {
            *word =
                join_fields::<P>((0..P).fold(0, |word, p| word | field::<P>(planes[p][b], k, p)));
        }
    }
}

/// Moves the candidates of `planes` whose bit is set in `accepted` to the
/// front of `out`, in order, as many as fit into it. The rest of `out` is
/// zero. Returns the number of accepted candidates. `planes` and `accepted`
/// are used up.
#[inline(always)]
pub(super) fn compact<const P: usize, const B: usize, const W: usize>(
    out: &mut [[u64; W]; P],
    planes: &mut [[u64; B]; P],
    accepted: &mut [u64; B],
) -> usize {
    // Bit by bit, a candidate moves right by the number of rejected ones
    // before it in its block: in round `i` by `2^i` if bit `i` of that
    // number is set. `zeros` marks the rejected candidates still to be
    // counted, and a parity over the marks at or below each position is the
    // next bit of their number.
    for b in 0..B {
        let mut mask = accepted[b];
        let mut zeros = !mask << 1;
        for plane in &mut *planes {
            plane[b] &= mask;
        }
        for round in 0..6 {
            let mut parity = zeros;
            for distance in 0..6 {
                parity ^= parity << (1 << distance);
            }
            let moving = parity & mask;
            mask = (mask ^ moving) | (moving >> (1 << round));
            for plane in &mut *planes {
                let t = plane[b] & moving;
                plane[b] = (plane[b] ^ t) | (t >> (1 << round));
            }
            zeros &= !parity;
        }
    }

    // `hits[b][w]` is all ones if block `b` starts in output word `w`.
    let mut hits = Zeroizing::new([[0u64; W]; B]);
    let mut offsets = Zeroizing::new([0u32; B]);
    let mut start = 0;
    for ((hits, accepted), offset) in hits.iter_mut().zip(&*accepted).zip(offsets.iter_mut()) {
        for (w, hit) in (0u64..).zip(hits) {
            *hit = (u64::from(start >> 6) ^ w).wrapping_sub(1) >> 63;
        }
        *offset = start & 63;
        start += accepted.count_ones();
    }
    let count = start as usize;
    ct_masks(hits.as_flattened_mut());

    *out = [[0; W]; P];
    for (b, (hits, &offset)) in hits.iter().zip(offsets.iter()).enumerate() {
        for (out, plane) in out.iter_mut().zip(&*planes) {
            // The part of the block in the word it starts in and the rest.
            let low = shl(plane[b], offset);
            let high = shr(plane[b] >> 1, 63 - offset);
            for (w, out) in out.iter_mut().enumerate() {
                *out |= low & hits[w];
                if w > 0 {
                    *out |= high & hits[w - 1];
                }
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::super::arith::Arith;
    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::XorShift64;

    fn check<const P: usize, const B: usize, const W: usize>(rng: &mut XorShift64) {
        let candidate = |words: &[[u64; P]], i: usize| {
            let bit = P * (i % 64);
            words[i / 64][bit / 64] >> (bit % 64) & ((1 << P) - 1)
        };
        for density in [0, 1, 8, 32, 56, 63, 64] {
            for _ in 0..16 {
                let words: [[u64; P]; B] =
                    core::array::from_fn(|_| core::array::from_fn(|_| rng.next_u64()));
                let accepted: [u64; B] = core::array::from_fn(|_| {
                    (0..64).fold(0, |mask, i| {
                        mask | u64::from(rng.next_u64() % 64 < density) << i
                    })
                });
                let mut expected: Vec<u64> = (0..64 * B)
                    .filter(|i| accepted[i / 64] >> (i % 64) & 1 == 1)
                    .map(|i| candidate(&words, i))
                    .collect();
                let count = expected.len();
                expected.resize(64 * W, 0);
                expected.truncate(64 * W);
                for arith in Arith::all() {
                    let mut planes = [[0; B]; P];
                    let mut out = [[0; W]; P];
                    let mut selected = [[0; P]; W];
                    let used = arith.vectorize(|| {
                        to_planes(&mut planes, &mut words.clone());
                        let used = compact(&mut out, &mut planes, &mut accepted.clone());
                        from_planes(&mut selected, &out);
                        used
                    });
                    assert_eq!(used, count);
                    let actual: Vec<u64> = (0..64 * W).map(|i| candidate(&selected, i)).collect();
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    /// The shifts for 32-bit targets, tested on all of them.
    #[test]
    fn halved_shifts_match_native_shifts() {
        let mut rng = XorShift64::new(0x7368_6966_7473_2121);
        for x in [0, 1, 1 << 31, 1 << 32, 1 << 63, u64::MAX, rng.next_u64()] {
            for n in 0..64 {
                assert_eq!(shl_halves(x, n), x << n, "{x:#x} << {n}");
                assert_eq!(shr_halves(x, n), x >> n, "{x:#x} >> {n}");
                assert_eq!((shl(x, n), shr(x, n)), (x << n, x >> n));
            }
        }
    }

    /// Every parameter set used by the samplers keeps exactly the accepted
    /// candidates in order, from none to all of them.
    #[test]
    fn compact_keeps_accepted_candidates_in_order() {
        let mut rng = XorShift64::new(0x636f_6d70_6163_7421);
        check::<4, 16, 4>(&mut rng);
        check::<4, 8, 4>(&mut rng);
        check::<4, 4, 4>(&mut rng);
        check::<8, 4, 1>(&mut rng);
        check::<8, 1, 1>(&mut rng);
    }

    #[test]
    fn planes_hold_one_bit_of_every_candidate() {
        let mut rng = XorShift64::new(0x706c_616e_6573_2121);
        let words: [[u64; 4]; 2] =
            core::array::from_fn(|_| core::array::from_fn(|_| rng.next_u64()));
        let bytes: [[u64; 8]; 2] =
            core::array::from_fn(|_| core::array::from_fn(|_| rng.next_u64()));
        let (mut nibble_planes, mut byte_planes) = ([[0; 2]; 4], [[0; 2]; 8]);
        to_planes(&mut nibble_planes, &mut words.clone());
        to_planes(&mut byte_planes, &mut bytes.clone());
        for i in 0..128 {
            for (p, plane) in nibble_planes.iter().enumerate() {
                let bit = 4 * (i % 64) + p;
                assert_eq!(
                    plane[i / 64] >> (i % 64) & 1,
                    words[i / 64][bit / 64] >> (bit % 64) & 1
                );
            }
            for (p, plane) in byte_planes.iter().enumerate() {
                let bit = 8 * (i % 64) + p;
                assert_eq!(
                    plane[i / 64] >> (i % 64) & 1,
                    bytes[i / 64][bit / 64] >> (bit % 64) & 1
                );
            }
        }
    }
}
