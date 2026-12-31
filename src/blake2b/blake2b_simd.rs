//! BLAKE2b compression with nightly portable SIMD.

use core::simd::{Simd, simd_swizzle};

use super::{BLOCKBYTES, IV};
use crate::utils::load_u64_le;

#[inline(always)]
fn loadm(block: &[u8; BLOCKBYTES]) -> [Simd<u64, 4>; 8] {
    macro_rules! load_pair {
        ($start:expr) => {{
            let m0 = load_u64_le(&block[$start..$start + 8]);
            let m1 = load_u64_le(&block[$start + 8..$start + 16]);
            Simd::from_array([m0, m1, m0, m1])
        }};
    }

    [
        load_pair!(0),
        load_pair!(16),
        load_pair!(32),
        load_pair!(48),
        load_pair!(64),
        load_pair!(80),
        load_pair!(96),
        load_pair!(112),
    ]
}

#[inline(always)]
fn rotru64<const N: u64>(v: Simd<u64, 4>) -> Simd<u64, 4> {
    (v >> Simd::splat(N)) | (v << Simd::splat(64 - N))
}

#[inline(always)]
fn g1(
    a: &mut Simd<u64, 4>,
    b: &mut Simd<u64, 4>,
    c: &mut Simd<u64, 4>,
    d: &mut Simd<u64, 4>,
    m: &Simd<u64, 4>,
) {
    *a = *a + *b + *m;
    *d = rotru64::<32>(*d ^ *a);
    *c += *d;
    *b = rotru64::<24>(*b ^ *c);
}

#[inline(always)]
fn g2(
    a: &mut Simd<u64, 4>,
    b: &mut Simd<u64, 4>,
    c: &mut Simd<u64, 4>,
    d: &mut Simd<u64, 4>,
    m: &Simd<u64, 4>,
) {
    *a = *a + *b + *m;
    *d = rotru64::<16>(*d ^ *a);
    *c += *d;
    *b = rotru64::<63>(*b ^ *c);
}

#[inline(always)]
fn permute(a: &mut Simd<u64, 4>, c: &mut Simd<u64, 4>, d: &mut Simd<u64, 4>) {
    *a = simd_swizzle!(*a, [3, 0, 1, 2]);
    *d = simd_swizzle!(*d, [2, 3, 0, 1]);
    *c = simd_swizzle!(*c, [1, 2, 3, 0]);
}

#[inline(always)]
fn unpermute(a: &mut Simd<u64, 4>, c: &mut Simd<u64, 4>, d: &mut Simd<u64, 4>) {
    *a = simd_swizzle!(*a, [1, 2, 3, 0]);
    *d = simd_swizzle!(*d, [2, 3, 0, 1]);
    *c = simd_swizzle!(*c, [3, 0, 1, 2]);
}

/// One BLAKE2b compression of `block` into `sh`.
///
/// The working state and the message words only flow through inlined helpers,
/// so they live in vector registers and compiler spill slots, which are out of
/// Rust's reach and are not wiped.
#[inline]
pub(super) fn compress(sh: &mut [u64; 8], st: &[u64; 2], sf: &[u64; 2], block: &[u8; BLOCKBYTES]) {
    let iv0 = Simd::from_array([sh[0], sh[1], sh[2], sh[3]]);
    let iv1 = Simd::from_array([sh[4], sh[5], sh[6], sh[7]]);
    let mut a = iv0;
    let mut b = iv1;
    let mut c = Simd::from_array([IV[0], IV[1], IV[2], IV[3]]);
    let mut d = Simd::from_array([IV[4] ^ st[0], IV[5] ^ st[1], IV[6] ^ sf[0], IV[7] ^ sf[1]]);

    let m = loadm(block);

    // Message words `$w` as a vector: word `w` is lane `w % 2` (and again
    // `w % 2 + 2`) of `m[w / 2]`.
    macro_rules! words {
        ($w0:literal, $w1:literal, $w2:literal, $w3:literal) => {{
            const LOW: [usize; 4] = [$w0 % 2, $w1 % 2 + 4, $w0 % 2 + 2, $w1 % 2 + 6];
            const HIGH: [usize; 4] = [$w2 % 2, $w3 % 2 + 4, $w2 % 2 + 2, $w3 % 2 + 6];
            let low = simd_swizzle!(m[$w0 / 2], m[$w1 / 2], LOW);
            let high = simd_swizzle!(m[$w2 / 2], m[$w3 / 2], HIGH);
            simd_swizzle!(low, high, [0, 1, 6, 7])
        }};
    }
    // One full round; `$s*` are its SIGMA permutation entries. The diagonal
    // words start from the last pair because `permute` leaves `b` in place.
    macro_rules! round {
        (
            $s0:literal,
            $s1:literal,
            $s2:literal,
            $s3:literal,
            $s4:literal,
            $s5:literal,
            $s6:literal,
            $s7:literal,
            $s8:literal,
            $s9:literal,
            $s10:literal,
            $s11:literal,
            $s12:literal,
            $s13:literal,
            $s14:literal,
            $s15:literal
        ) => {
            g1(&mut a, &mut b, &mut c, &mut d, &words!($s0, $s2, $s4, $s6));
            g2(&mut a, &mut b, &mut c, &mut d, &words!($s1, $s3, $s5, $s7));
            permute(&mut a, &mut c, &mut d);
            g1(
                &mut a,
                &mut b,
                &mut c,
                &mut d,
                &words!($s14, $s8, $s10, $s12),
            );
            g2(
                &mut a,
                &mut b,
                &mut c,
                &mut d,
                &words!($s15, $s9, $s11, $s13),
            );
            unpermute(&mut a, &mut c, &mut d);
        };
    }

    round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
    round!(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4);
    round!(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8);
    round!(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13);
    round!(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9);
    round!(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11);
    round!(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10);
    round!(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5);
    round!(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0);
    round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);

    [sh[0], sh[1], sh[2], sh[3]] = (iv0 ^ a ^ c).to_array();
    [sh[4], sh[5], sh[6], sh[7]] = (iv1 ^ b ^ d).to_array();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake2b::blake2b_soft;
    use crate::utils::test_util::XorShift64;

    /// Agrees with the soft backend (register-scheduled rounds or x86-64
    /// kernels where those are compiled in) on random chaining states,
    /// counters, flags and blocks.
    #[test]
    fn test_compress_matches_soft() {
        let mut rng = XorShift64::new(0xa409_3822_299f_31d0);
        for _ in 0..200 {
            let h: [u64; 8] = core::array::from_fn(|_| rng.next_u64());
            let t = [rng.next_u64(), rng.next_u64()];
            let f = [rng.next_u64(), rng.next_u64()];
            let mut block = [0u8; BLOCKBYTES];
            for chunk in block.as_chunks_mut::<8>().0 {
                *chunk = rng.next_u64().to_le_bytes();
            }
            let mut expected = h;
            blake2b_soft::compress(&mut expected, &t, &f, &block);
            let mut actual = h;
            compress(&mut actual, &t, &f, &block);
            assert_eq!(actual, expected);
        }
    }
}
