use core::simd::Simd;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{BLOCK_SIZE, pad_partial_block};
use crate::types::*;
use crate::utils::{load_u32_le, load_u64_le};

const LANES: usize = 4;
const MASK26: u64 = (1 << 26) - 1;
const HIBIT: u64 = 1 << 24;

type Fe = [u64; 5];
type Fe4 = [Simd<u64, LANES>; 5];

#[derive(Default, Zeroize, ZeroizeOnDrop)]
pub struct Poly1305 {
    r: Fe,
    r2: Fe,
    r3: Fe,
    r4: Fe,
    h: Fe,
    pad: [u64; 2],
    /// Pending partial block as little-endian bytes; only the low `buflen`
    /// bytes are meaningful. A `u128` zeroizes in one store, where a byte
    /// array costs one volatile store per byte on every finalize and drop.
    buffer: u128,
    buflen: usize,
}

pub type Key = StackByteArray<32>;

#[inline(always)]
fn block_to_fe(block: &[u8], hibit: u64) -> Fe {
    let t0 = load_u32_le(&block[0..4]) as u64;
    let t1 = load_u32_le(&block[4..8]) as u64;
    let t2 = load_u32_le(&block[8..12]) as u64;
    let t3 = load_u32_le(&block[12..16]) as u64;

    [
        t0 & MASK26,
        ((t0 >> 26) | (t1 << 6)) & MASK26,
        ((t1 >> 20) | (t2 << 12)) & MASK26,
        ((t2 >> 14) | (t3 << 18)) & MASK26,
        ((t3 >> 8) & MASK26) | hibit,
    ]
}

/// The clamped `r` as 26-bit limbs, clamped in limb form (the poly1305-donna
/// masks) rather than on a byte copy of the key: at opt-level `z` the copy's
/// `copy_from_slice` is out of line and got `&mut` to that unwiped local.
#[inline(always)]
fn key_to_r(key: &[u8]) -> Fe {
    let t0 = load_u32_le(&key[0..4]) as u64;
    let t1 = load_u32_le(&key[4..8]) as u64;
    let t2 = load_u32_le(&key[8..12]) as u64;
    let t3 = load_u32_le(&key[12..16]) as u64;

    [
        t0 & 0x3ff_ffff,
        ((t0 >> 26) | (t1 << 6)) & 0x3ff_ff03,
        ((t1 >> 20) | (t2 << 12)) & 0x3ff_c0ff,
        ((t2 >> 14) | (t3 << 18)) & 0x3f0_3fff,
        (t3 >> 8) & 0x00f_ffff,
    ]
}

// The limb helpers below take the accumulator and key powers by value, so
// they are `#[inline(always)]` and spell out their limbs: at opt-level `z` an
// out-of-line helper, or the `array::from_fn` closure specialisation, gets
// those limbs through unwiped stack temporaries. Inlined, they stay in
// registers and spill slots, which are not wiped.
#[inline(always)]
fn fe_add(lhs: Fe, rhs: Fe) -> Fe {
    [
        lhs[0].wrapping_add(rhs[0]),
        lhs[1].wrapping_add(rhs[1]),
        lhs[2].wrapping_add(rhs[2]),
        lhs[3].wrapping_add(rhs[3]),
        lhs[4].wrapping_add(rhs[4]),
    ]
}

#[inline(always)]
fn fe_carry(mut h: Fe) -> Fe {
    let mut c = h[0] >> 26;
    h[0] &= MASK26;
    h[1] += c;
    c = h[1] >> 26;
    h[1] &= MASK26;
    h[2] += c;
    c = h[2] >> 26;
    h[2] &= MASK26;
    h[3] += c;
    c = h[3] >> 26;
    h[3] &= MASK26;
    h[4] += c;
    c = h[4] >> 26;
    h[4] &= MASK26;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= MASK26;
    h[1] += c;
    h
}

#[inline(always)]
fn fe_mul(lhs: Fe, rhs: Fe) -> Fe {
    let rhs1_5 = rhs[1] * 5;
    let rhs2_5 = rhs[2] * 5;
    let rhs3_5 = rhs[3] * 5;
    let rhs4_5 = rhs[4] * 5;

    let d0 =
        lhs[0] * rhs[0] + lhs[1] * rhs4_5 + lhs[2] * rhs3_5 + lhs[3] * rhs2_5 + lhs[4] * rhs1_5;
    let mut d1 =
        lhs[0] * rhs[1] + lhs[1] * rhs[0] + lhs[2] * rhs4_5 + lhs[3] * rhs3_5 + lhs[4] * rhs2_5;
    let mut d2 =
        lhs[0] * rhs[2] + lhs[1] * rhs[1] + lhs[2] * rhs[0] + lhs[3] * rhs4_5 + lhs[4] * rhs3_5;
    let mut d3 =
        lhs[0] * rhs[3] + lhs[1] * rhs[2] + lhs[2] * rhs[1] + lhs[3] * rhs[0] + lhs[4] * rhs4_5;
    let mut d4 =
        lhs[0] * rhs[4] + lhs[1] * rhs[3] + lhs[2] * rhs[2] + lhs[3] * rhs[1] + lhs[4] * rhs[0];

    let mut h = [0u64; 5];
    let mut c = d0 >> 26;
    h[0] = d0 & MASK26;
    d1 += c;
    c = d1 >> 26;
    h[1] = d1 & MASK26;
    d2 += c;
    c = d2 >> 26;
    h[2] = d2 & MASK26;
    d3 += c;
    c = d3 >> 26;
    h[3] = d3 & MASK26;
    d4 += c;
    c = d4 >> 26;
    h[4] = d4 & MASK26;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= MASK26;
    h[1] += c;
    h
}

#[inline(always)]
fn fe4_splat(x: Fe) -> Fe4 {
    [
        Simd::splat(x[0]),
        Simd::splat(x[1]),
        Simd::splat(x[2]),
        Simd::splat(x[3]),
        Simd::splat(x[4]),
    ]
}

#[inline(always)]
fn fe4_add(lhs: Fe4, rhs: Fe4) -> Fe4 {
    [
        lhs[0] + rhs[0],
        lhs[1] + rhs[1],
        lhs[2] + rhs[2],
        lhs[3] + rhs[3],
        lhs[4] + rhs[4],
    ]
}

#[inline(always)]
fn fe4_mul(lhs: Fe4, rhs: Fe4) -> Fe4 {
    let five = Simd::splat(5);
    let rhs1_5 = rhs[1] * five;
    let rhs2_5 = rhs[2] * five;
    let rhs3_5 = rhs[3] * five;
    let rhs4_5 = rhs[4] * five;

    let d0 =
        lhs[0] * rhs[0] + lhs[1] * rhs4_5 + lhs[2] * rhs3_5 + lhs[3] * rhs2_5 + lhs[4] * rhs1_5;
    let mut d1 =
        lhs[0] * rhs[1] + lhs[1] * rhs[0] + lhs[2] * rhs4_5 + lhs[3] * rhs3_5 + lhs[4] * rhs2_5;
    let mut d2 =
        lhs[0] * rhs[2] + lhs[1] * rhs[1] + lhs[2] * rhs[0] + lhs[3] * rhs4_5 + lhs[4] * rhs3_5;
    let mut d3 =
        lhs[0] * rhs[3] + lhs[1] * rhs[2] + lhs[2] * rhs[1] + lhs[3] * rhs[0] + lhs[4] * rhs4_5;
    let mut d4 =
        lhs[0] * rhs[4] + lhs[1] * rhs[3] + lhs[2] * rhs[2] + lhs[3] * rhs[1] + lhs[4] * rhs[0];

    let mask = Simd::splat(MASK26);
    let shift = Simd::splat(26);
    let mut h = [Simd::splat(0); 5];
    let mut c = d0 >> shift;
    h[0] = d0 & mask;
    d1 += c;
    c = d1 >> shift;
    h[1] = d1 & mask;
    d2 += c;
    c = d2 >> shift;
    h[2] = d2 & mask;
    d3 += c;
    c = d3 >> shift;
    h[3] = d3 & mask;
    d4 += c;
    c = d4 >> shift;
    h[4] = d4 & mask;
    h[0] += c * five;
    c = h[0] >> shift;
    h[0] &= mask;
    h[1] += c;
    h
}

#[inline(always)]
fn blocks_to_fe4(input: &[u8], group: usize, h: Fe) -> Fe4 {
    let mut limbs = [[0u64; LANES]; 5];

    let blocks = input[group * LANES * BLOCK_SIZE..][..LANES * BLOCK_SIZE]
        .as_chunks::<BLOCK_SIZE>()
        .0;
    for (lane, block) in blocks.iter().enumerate() {
        let mut fe = block_to_fe(block, HIBIT);
        if group == 0 && lane == 0 {
            fe = fe_add(fe, h);
        }

        for i in 0..5 {
            limbs[i][lane] = fe[i];
        }
    }

    [
        Simd::from(limbs[0]),
        Simd::from(limbs[1]),
        Simd::from(limbs[2]),
        Simd::from(limbs[3]),
        Simd::from(limbs[4]),
    ]
}

#[inline(always)]
fn lane_sum(v: Simd<u64, LANES>) -> u64 {
    let lanes = v.to_array();
    lanes[0] + lanes[1] + lanes[2] + lanes[3]
}

#[inline(always)]
fn sum_lanes(v: Fe4) -> Fe {
    fe_carry([
        lane_sum(v[0]),
        lane_sum(v[1]),
        lane_sum(v[2]),
        lane_sum(v[3]),
        lane_sum(v[4]),
    ])
}

impl Poly1305 {
    pub fn new<K>(key: &K) -> Self
    where
        K: ByteArray<32>,
    {
        let key = key.as_array();
        let r = key_to_r(&key[..16]);
        let r2 = fe_mul(r, r);
        let r3 = fe_mul(r2, r);
        let r4 = fe_mul(r2, r2);

        Poly1305 {
            r,
            r2,
            r3,
            r4,
            h: [0; 5],
            pad: [load_u64_le(&key[16..24]), load_u64_le(&key[24..32])],
            buffer: 0,
            buflen: 0,
        }
    }

    pub fn update(&mut self, input: &[u8]) {
        let mut m = input;
        if self.buflen > 0 {
            let input_block_end = core::cmp::min(BLOCK_SIZE - self.buflen, input.len());
            let mut block = self.buffer.to_le_bytes();
            block[self.buflen..self.buflen + input_block_end]
                .copy_from_slice(&m[..input_block_end]);
            self.buflen += input_block_end;

            if self.buflen < BLOCK_SIZE {
                self.buffer = u128::from_le_bytes(block);
                return;
            }

            self.buffer = 0;
            self.buflen = 0;
            self.blocks(&block, false);

            m = &m[input_block_end..];
        }

        let full_blocks_end = m.len() - (m.len() % BLOCK_SIZE);
        self.blocks(&m[..full_blocks_end], false);

        if full_blocks_end < m.len() {
            let rest = &m[full_blocks_end..];
            let mut block = [0u8; BLOCK_SIZE];
            block[..rest.len()].copy_from_slice(rest);
            self.buffer = u128::from_le_bytes(block);
            self.buflen = rest.len();
        }
    }

    fn blocks_scalar(&mut self, input: &[u8], hibit: u64) {
        debug_assert_eq!(input.len() % BLOCK_SIZE, 0);

        for m in input.as_chunks::<BLOCK_SIZE>().0 {
            self.h = fe_mul(fe_add(self.h, block_to_fe(m, hibit)), self.r);
        }
    }

    /// Four-lane block loop over `self.h` with the stored key powers. Its
    /// working values live only in registers and compiler spill slots, which
    /// are out of Rust's reach and are not wiped; the state itself is wiped
    /// by `finalize` and on drop.
    fn blocks(&mut self, input: &[u8], partial: bool) {
        if input.is_empty() {
            return;
        }

        if partial {
            debug_assert_eq!(input.len(), BLOCK_SIZE);
            self.blocks_scalar(input, 0);
            return;
        }

        let prefix_len = (input.len() / BLOCK_SIZE % LANES) * BLOCK_SIZE;
        if prefix_len != 0 {
            self.blocks_scalar(&input[..prefix_len], HIBIT);
        }

        let input = &input[prefix_len..];
        if input.is_empty() {
            return;
        }

        let group_count = input.len() / (LANES * BLOCK_SIZE);
        let r4 = fe4_splat(self.r4);
        let mut t = blocks_to_fe4(input, 0, self.h);

        for group in 1..group_count {
            t = fe4_add(fe4_mul(t, r4), blocks_to_fe4(input, group, [0; 5]));
        }

        let powers = [
            Simd::from([self.r4[0], self.r3[0], self.r2[0], self.r[0]]),
            Simd::from([self.r4[1], self.r3[1], self.r2[1], self.r[1]]),
            Simd::from([self.r4[2], self.r3[2], self.r2[2], self.r[2]]),
            Simd::from([self.r4[3], self.r3[3], self.r2[3], self.r[3]]),
            Simd::from([self.r4[4], self.r3[4], self.r2[4], self.r[4]]),
        ];

        self.h = sum_lanes(fe4_mul(t, powers));
    }

    #[cfg(test)]
    pub fn finalize_to_array(&mut self) -> [u8; BLOCK_SIZE] {
        let mut mac = [0u8; 16];
        self.finalize(&mut mac);
        mac
    }

    pub fn finalize(&mut self, output: &mut [u8]) {
        if self.buflen > 0 {
            let block = self.buffer.to_le_bytes();
            self.blocks(&pad_partial_block(&block[..self.buflen]), true);
        }

        let mut h = fe_carry(self.h);
        h = fe_carry(h);

        let mut g = [0u64; 5];
        g[0] = h[0] + 5;
        let mut c = g[0] >> 26;
        g[0] &= MASK26;
        for i in 1..4 {
            g[i] = h[i] + c;
            c = g[i] >> 26;
            g[i] &= MASK26;
        }
        g[4] = h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g[4] >> 63).wrapping_sub(1);
        g[4] &= MASK26;
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        let f0 = h[0] | (h[1] << 26) | (h[2] << 52);
        let f1 = (h[2] >> 12) | (h[3] << 14) | (h[4] << 40);

        let f0 = f0 as u128 + self.pad[0] as u128;
        let f1 = f1 as u128 + self.pad[1] as u128 + (f0 >> 64);

        // Array stores rather than `copy_from_slice`, which at opt-level `z`
        // and `s` stays out of line and takes the tag words by reference from
        // an unwiped stack temporary.
        let (words, _) = output.as_chunks_mut::<8>();
        words[0] = (f0 as u64).to_le_bytes();
        words[1] = (f1 as u64).to_le_bytes();

        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::poly1305::poly1305_soft;
    use crate::test_prelude::*;

    static_assertions::assert_impl_all!(Poly1305: zeroize::ZeroizeOnDrop);
    const _: () = assert!(core::mem::needs_drop::<Poly1305>());

    #[cfg(all(feature = "nightly", not(tarpaulin)))]
    extern crate test;

    fn simd_mac(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; BLOCK_SIZE] {
        let key = Key::from(key);
        let mut mac = Poly1305::new(&key);
        for chunk in chunks {
            mac.update(chunk);
        }
        mac.finalize_to_array()
    }

    fn soft_mac(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; BLOCK_SIZE] {
        let key = poly1305_soft::Key::from(key);
        let mut mac = poly1305_soft::Poly1305::new(&key);
        for chunk in chunks {
            mac.update(chunk);
        }
        mac.finalize_to_array()
    }

    fn chunk_message_with_pattern<'a>(message: &'a [u8], pattern: &[usize]) -> Vec<&'a [u8]> {
        let mut chunks = Vec::new();
        let mut offset = 0;
        let mut pattern_index = 0;

        while offset < message.len() {
            let chunk_len = pattern[pattern_index % pattern.len()].min(message.len() - offset);
            chunks.push(&message[offset..offset + chunk_len]);
            offset += chunk_len;
            pattern_index += 1;
        }

        if chunks.is_empty() {
            chunks.push(message);
        }

        chunks
    }

    fn chunk_message_with_splits<'a>(message: &'a [u8], splits: &[usize]) -> Vec<&'a [u8]> {
        let mut chunks = Vec::new();
        let mut offset = 0;

        for split in splits {
            if offset == message.len() {
                break;
            }

            let chunk_len = (*split).min(message.len() - offset);
            chunks.push(&message[offset..offset + chunk_len]);
            offset += chunk_len;
        }

        if offset < message.len() {
            chunks.push(&message[offset..]);
        }

        if chunks.is_empty() {
            chunks.push(message);
        }

        chunks
    }

    fn assert_matches_soft(key: &[u8; 32], chunks: &[&[u8]]) {
        assert_eq!(simd_mac(key, chunks), soft_mac(key, chunks));
    }

    #[test]
    fn test_example_vector() {
        let key = Key::from(&[
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ]);
        let text = b"Cryptographic Forum Research Group";

        let mut mac = Poly1305::new(&key);
        mac.update(text);
        let mac = mac.finalize_to_array();

        assert_eq!(
            mac,
            [
                0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
                0x27, 0xa9,
            ]
        );
    }

    #[cfg(dryoc_native_tests)]
    #[test]
    fn test_libsodium_varied_lengths_and_chunking() {
        use crate::native_test_util::onetimeauth_poly1305;
        use crate::rng::copy_randombytes;

        let random_u32 = || {
            let mut bytes = [0u8; 4];
            copy_randombytes(&mut bytes);
            u32::from_le_bytes(bytes)
        };

        let key = Key::generate();

        for len in 0..260 {
            let mut data = vec![0u8; len];
            copy_randombytes(&mut data);

            let mut mac = Poly1305::new(&key);
            for chunk in data.chunks(7) {
                mac.update(chunk);
            }
            let mac = mac.finalize_to_array();

            let so_mac = onetimeauth_poly1305(&data, &key);
            assert_eq!(mac, so_mac, "len={}", len);
        }

        for _ in 0..20 {
            let rand_usize = (random_u32() % 4096) as usize;
            let mut data = vec![0u8; rand_usize];
            copy_randombytes(&mut data);

            let mut mac = Poly1305::new(&key);
            mac.update(&data);
            let mac = mac.finalize_to_array();

            let so_mac = onetimeauth_poly1305(&data, &key);
            assert_eq!(mac, so_mac, "len={}", rand_usize);
        }
    }

    proptest! {
        #![proptest_config(crate::utils::test_util::proptest_config(256))]

        #[test]
        fn proptest_simd_matches_soft_one_shot(
            key in any::<[u8; 32]>(),
            message in prop::collection::vec(any::<u8>(), 0..8192),
        ) {
            assert_matches_soft(&key, &[&message]);
        }

        #[test]
        fn proptest_simd_matches_soft_fixed_chunk_patterns(
            key in any::<[u8; 32]>(),
            message in prop::collection::vec(any::<u8>(), 0..8192),
        ) {
            for pattern in [
                &[1][..],
                &[7],
                &[15],
                &[16],
                &[17],
                &[31],
                &[3, 5, 8, 13, 21],
                &[64, 1, 32, 7],
            ] {
                let chunks = chunk_message_with_pattern(&message, pattern);
                assert_matches_soft(&key, &chunks);
            }
        }

        #[test]
        fn proptest_simd_matches_soft_random_chunking(
            key in any::<[u8; 32]>(),
            message in prop::collection::vec(any::<u8>(), 0..8192),
            splits in prop::collection::vec(1usize..128, 0..256),
        ) {
            let chunks = chunk_message_with_splits(&message, &splits);
            assert_matches_soft(&key, &chunks);
        }
    }

    #[cfg(all(feature = "nightly", not(tarpaulin)))]
    fn bench_poly1305(b: &mut test::Bencher, len: usize) {
        use crate::rng::copy_randombytes;

        let key = Key::generate();
        let mut input = vec![0u8; len];
        copy_randombytes(&mut input);
        b.bytes = len as u64;

        b.iter(|| {
            let mut mac = Poly1305::new(test::black_box(&key));
            mac.update(test::black_box(&input));
            test::black_box(mac.finalize_to_array());
        });
    }

    #[cfg(all(feature = "nightly", not(tarpaulin)))]
    #[bench]
    fn poly1305_64b_bench(b: &mut test::Bencher) {
        bench_poly1305(b, crate::poly1305::bench_inputs::BYTES_64);
    }

    #[cfg(all(feature = "nightly", not(tarpaulin)))]
    #[bench]
    fn poly1305_1k_bench(b: &mut test::Bencher) {
        bench_poly1305(b, crate::poly1305::bench_inputs::KIB_1);
    }

    #[cfg(all(feature = "nightly", not(tarpaulin)))]
    #[bench]
    fn poly1305_16k_bench(b: &mut test::Bencher) {
        bench_poly1305(b, crate::poly1305::bench_inputs::KIB_16);
    }

    #[cfg(all(feature = "nightly", not(tarpaulin)))]
    #[bench]
    fn poly1305_1m_bench(b: &mut test::Bencher) {
        bench_poly1305(b, crate::poly1305::bench_inputs::MIB_1);
    }
}
