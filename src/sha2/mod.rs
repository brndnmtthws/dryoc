//! Shared Merkle–Damgård plumbing for the SHA-2 hashers.
//!
//! [`crate::sha256`] and [`crate::sha512`] differ only in word width, length
//! counter width, block size, initial state and compression function. The
//! buffering, padding and zeroization around those are identical, so each
//! module instantiates them once through [`sha2_hasher!`]; everything is
//! monomorphized per invocation and there is no runtime dispatch.

use crate::utils::{load_padded_u128, store_u128};

pub(crate) mod sha2_soft;
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub(crate) mod sha2_x86_64;

/// Fills `chunks` with the end of a message: `rest`, a one bit, zeros, and
/// `bits`, the message's length, big-endian in the last bytes. (SHA-256's
/// length field is half as wide as SHA-512's, but its lengths fit it.)
///
/// Every chunk is written once, by one store of its own. The kernels load whole
/// chunks, and a load waits for the store buffer to drain if its bytes come
/// from two stores, or, on AMD CPUs, from the overlapping or unaligned wide
/// stores of `memcpy` and `memset`. Fewer stores also let more short messages
/// overlap in the CPU.
#[inline(always)]
pub(crate) fn pad<const N: usize>(chunks: &mut [[u8; 16]; N], rest: &[u8], bits: u128) {
    let (whole, partial) = rest.as_chunks::<16>();
    let partial = load_padded_u128(partial, 0x80);
    let bits = bits.swap_bytes();
    for (chunk, whole) in chunks.iter_mut().zip(whole) {
        store_u128(chunk, u128::from_le_bytes(*whole));
    }
    if whole.len() == N - 1 {
        store_u128(&mut chunks[N - 1], partial | bits);
        return;
    }
    store_u128(&mut chunks[whole.len()], partial);
    for chunk in &mut chunks[whole.len() + 1..N - 1] {
        store_u128(chunk, 0);
    }
    store_u128(&mut chunks[N - 1], bits);
}

/// Defines a SHA-2 hasher type and its `impl`s.
///
/// - `$name`: the hasher type; leading attributes (docs) are applied to it.
/// - `$algo`: the algorithm name for the generated method docs.
/// - `$word`: the state word type; the digest is the state in big-endian words.
/// - `$len`: the message length counter type, as wide as the bit-length field
///   in the final block.
/// - `$block_bytes`: the block size in bytes.
/// - `$digest_bytes`: the digest size constant.
/// - `$iv`: the initial state, `[$word; 8]`.
/// - `$compress`: `fn(&mut [$word; 8], &[[u8; $block_bytes]])`, compressing
///   whole blocks into the state.
/// - `$compress2`: `fn(&mut [$word; 8], &[u8; $block_bytes], &mut [$word; 8],
///   &[u8; $block_bytes])`, compressing one block into each of two states.
/// - `$wipe_words`: the function of `crate::utils` that zeroizes `$word`s.
macro_rules! sha2_hasher {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        algorithm: $algo:literal,
        word: $word:ty,
        length: $len:ty,
        block_bytes: $block_bytes:expr,
        digest_bytes: $digest_bytes:expr,
        iv: $iv:expr,
        compress: $compress:path,
        compress2: $compress2:path,
        wipe_words: $wipe_words:ident,
    ) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name {
            state: [$word; 8],
            buffer: [u8; $block_bytes],
            buflen: usize,
            /// Total bytes absorbed so far.
            len: $len,
        }

        impl $name {
            #[doc = concat!("Returns a new ", $algo, " hasher instance.")]
            #[must_use]
            pub fn new() -> Self {
                Self {
                    state: $iv,
                    buffer: [0u8; $block_bytes],
                    buflen: 0,
                    len: 0,
                }
            }

            /// Absorbs `a` into the fresh hasher `self` and `b` into the fresh
            /// hasher `other` (the HMAC inner and outer key blocks) without
            /// buffering.
            ///
            /// The key-equivalent chaining states are compressed in place, so
            /// the only copies are the hashers' own, which are wiped on drop.
            #[inline]
            pub(crate) fn absorb_key_blocks(
                &mut self,
                a: &[u8; $block_bytes],
                other: &mut Self,
                b: &[u8; $block_bytes],
            ) {
                debug_assert!(self.len == 0 && self.buflen == 0);
                debug_assert!(other.len == 0 && other.buflen == 0);
                $compress2(&mut self.state, a, &mut other.state, b);
                self.len = $block_bytes as _;
                other.len = $block_bytes as _;
            }

            /// A fresh hasher whose length counter claims `len` bytes were
            /// already absorbed, for exercising the length field of the final
            /// block without feeding that many bytes.
            #[cfg(all(test, feature = "alloc"))]
            pub(crate) fn with_absorbed_len(len: $len) -> Self {
                Self { len, ..Self::new() }
            }

            #[doc = concat!(
                "One-time interface to compute ", $algo, " digest for `input`, copying result\n",
                "into `output`."
            )]
            pub fn compute_into_bytes<
                Output: $crate::types::MutByteArray<$digest_bytes>,
                Input: $crate::types::Bytes + ?Sized,
            >(
                output: &mut Output,
                input: &Input,
            ) {
                let input = input.as_slice();
                // Resolve the output first: it may panic on a short buffer, and no
                // secret-derived state exists yet at that point.
                let output = output.as_mut_array();
                let mut state = $iv;
                Self::finish_state(&mut state, input, input.len() as $len, output);
                $crate::utils::$wipe_words(&mut state);
            }

            /// Compresses `input`, which ends a message of `len` bytes, and the
            /// padding into `state`, and writes the digest. No hasher or
            /// buffering: the whole blocks come straight from `input`, and the
            /// padded rest makes one or two more.
            #[inline]
            fn finish_state(
                state: &mut [$word; 8],
                input: &[u8],
                len: $len,
                output: &mut [u8; $digest_bytes],
            ) {
                let (blocks, rest) = input.as_chunks::<$block_bytes>();
                if !blocks.is_empty() {
                    $compress(state, blocks);
                }
                let bits = len.wrapping_mul(8) as u128;
                if rest.len() < $block_bytes - size_of::<$len>() {
                    let mut tail = [[0u8; 16]; $block_bytes / 16];
                    $crate::sha2::pad(&mut tail, rest, bits);
                    $compress(state, tail.as_flattened().as_chunks().0);
                    $crate::utils::zeroize_bytes(tail.as_flattened_mut());
                } else {
                    let mut tail = [[0u8; 16]; 2 * $block_bytes / 16];
                    $crate::sha2::pad(&mut tail, rest, bits);
                    $compress(state, tail.as_flattened().as_chunks().0);
                    $crate::utils::zeroize_bytes(tail.as_flattened_mut());
                }
                let chunks = output.as_chunks_mut::<{ size_of::<$word>() }>().0;
                for (chunk, word) in chunks.iter_mut().zip(state) {
                    *chunk = word.to_be_bytes();
                }
            }

            #[doc = concat!("Updates ", $algo, " hash state with `input`.")]
            pub fn update<Input: $crate::types::Bytes + ?Sized>(&mut self, input: &Input) {
                let mut input = input.as_slice();
                self.len = self.len.wrapping_add(input.len() as $len);

                if self.buflen > 0 {
                    let take = ($block_bytes - self.buflen).min(input.len());
                    self.buffer[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
                    self.buflen += take;
                    input = &input[take..];
                    if self.buflen < $block_bytes {
                        return;
                    }
                    $compress(&mut self.state, core::slice::from_ref(&self.buffer));
                    // The buffer outlives this call and `Clone` copies it, so
                    // processed input must not stay in it.
                    $crate::utils::zeroize_bytes(&mut self.buffer);
                    self.buflen = 0;
                }

                let (blocks, rest) = input.as_chunks::<$block_bytes>();
                $compress(&mut self.state, blocks);
                self.buffer[..rest.len()].copy_from_slice(rest);
                self.buflen = rest.len();
            }

            /// [`Self::finalize_into_bytes`] without moving the hasher, for
            /// callers that own it in place (HMAC); the hasher is spent
            /// afterwards and must only be dropped, which wipes it.
            #[inline]
            pub(crate) fn finalize_in_place(&mut self, output: &mut [u8; $digest_bytes]) {
                // `update` wipes what it has processed.
                debug_assert!(self.buffer[self.buflen..].iter().all(|&b| b == 0));
                Self::finish_state(&mut self.state, &self.buffer[..self.buflen], self.len, output);
            }

            /// [`Self::update`] and [`Self::finalize_in_place`] in one, which
            /// needs no buffering after a whole number of blocks (such as the
            /// HMAC key pad).
            #[inline]
            pub(crate) fn finish_in_place(&mut self, input: &[u8], output: &mut [u8; $digest_bytes]) {
                if self.buflen == 0 {
                    self.len = self.len.wrapping_add(input.len() as $len);
                    Self::finish_state(&mut self.state, input, self.len, output);
                } else {
                    self.update(input);
                    self.finalize_in_place(output);
                }
            }

            $crate::sha2::digest_methods!($name, $algo, $digest_bytes);
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                $crate::utils::$wipe_words(&mut self.state);
                $crate::utils::zeroize_bytes(&mut self.buffer);
                ::zeroize::Zeroize::zeroize(&mut self.buflen);
                ::zeroize::Zeroize::zeroize(&mut self.len);
            }
        }
    };
}

pub(crate) use sha2_hasher;

/// The methods a fixed-output hasher (SHA-2 or SHA-3) derives from its `new`,
/// `compute_into_bytes` and `finalize_in_place`, for use inside its `impl`.
macro_rules! digest_methods {
    ($name:ident, $algo:literal, $digest_bytes:expr) => {
        #[doc = concat!("One-time interface to compute ", $algo, " digest for `input`.")]
        #[must_use]
        pub fn compute<
            Output: $crate::types::NewByteArray<$digest_bytes>,
            Input: $crate::types::Bytes + ?Sized,
        >(
            input: &Input,
        ) -> Output {
            let mut hash = Output::new_byte_array();
            Self::compute_into_bytes(&mut hash, input);
            hash
        }

        #[doc = concat!(
            "Wrapper around [`", stringify!($name), "::compute`], returning a [`Vec`](alloc::vec::Vec). Provided for\n",
            "convenience."
        )]
        #[cfg(feature = "alloc")]
        #[must_use]
        pub fn compute_to_vec<Input: $crate::types::Bytes + ?Sized>(input: &Input) -> alloc::vec::Vec<u8> {
            Self::compute::<$crate::types::StackByteArray<$digest_bytes>, _>(input).to_vec()
        }

        /// Consumes hasher and return final computed hash.
        #[must_use]
        pub fn finalize<Output: $crate::types::NewByteArray<$digest_bytes>>(mut self) -> Output {
            // In place, here and below, so `self` is not copied into another
            // frame and its own storage is what drops (wipes).
            let mut hash = Output::new_byte_array();
            self.finalize_in_place(hash.as_mut_array());
            hash
        }

        /// Consumes hasher and writes final computed hash into `output`.
        pub fn finalize_into_bytes<Output: $crate::types::MutByteArray<$digest_bytes>>(
            mut self,
            output: &mut Output,
        ) {
            self.finalize_in_place(output.as_mut_array());
        }

        /// Consumes hasher and returns final computed hash as a
        /// [`Vec`](alloc::vec::Vec).
        #[cfg(feature = "alloc")]
        #[must_use]
        pub fn finalize_to_vec(mut self) -> alloc::vec::Vec<u8> {
            let mut hash = $crate::types::StackByteArray::<$digest_bytes>::default();
            self.finalize_in_place(hash.as_mut_array());
            hash.to_vec()
        }
    };
}
pub(crate) use digest_methods;

/// Tests of what both instantiations share, and checks that `sha256` and
/// `sha512` run with their own types.
#[cfg(all(test, feature = "alloc"))]
pub(crate) mod tests {
    use core::fmt::Debug;

    use crate::sha256::Sha256;
    use crate::sha512::Sha512;
    use crate::test_prelude::*;
    use crate::utils::test_util::{XorShift64, pattern};

    /// Every buffer fill level and padding boundary, in one call and in
    /// irregular pieces, against `expected`.
    pub(crate) fn check_lengths_and_chunkings(
        block: usize,
        compute: impl Fn(&[u8]) -> Vec<u8>,
        hash_pieces: impl Fn(&[&[u8]]) -> Vec<u8>,
        expected: impl Fn(&[u8]) -> Vec<u8>,
    ) {
        let message = pattern(10 * block);
        for len in (0..3 * block + 16)
            .chain(
                [4, 8, 10]
                    .into_iter()
                    .flat_map(|n| n * block - 1..=n * block + 1),
            )
            .filter(|&len| len <= message.len())
        {
            let message = &message[..len];
            let expected = expected(message);
            assert_eq!(compute(message), expected, "len {len}");

            let mut pieces = vec![];
            let mut rest = message;
            for piece in [1, 7, block - 1, block, block + 1, 3 * block / 2, 3]
                .iter()
                .cycle()
            {
                if rest.is_empty() {
                    break;
                }
                let (piece, after) = rest.split_at(rest.len().min(*piece));
                pieces.push(piece);
                rest = after;
            }
            assert_eq!(hash_pieces(&pieces), expected, "chunked len {len}");
        }
    }

    /// Empty updates at every buffer state and updates that end exactly on
    /// a block boundary from a partially filled buffer, a whole block from an
    /// empty buffer, and finalization from both an empty and an almost-full
    /// buffer, against `expected`.
    pub(crate) fn check_empty_and_exact_fill_updates(
        block: usize,
        hash_pieces: impl Fn(&[&[u8]]) -> Vec<u8>,
        expected: impl Fn(&[u8]) -> Vec<u8>,
    ) {
        let message = pattern(3 * block);
        for len in [
            block,
            block + 1,
            2 * block,
            2 * block + 1,
            3 * block - 1,
            3 * block,
        ] {
            let message = &message[..len];
            let mut cuts: Vec<usize> = [0, 1, block, 2 * block, 3 * block - 1, len]
                .into_iter()
                .filter(|&cut| cut <= len)
                .collect();
            cuts.dedup();
            let mut pieces = vec![&b""[..]];
            for window in cuts.windows(2) {
                pieces.extend([&message[window[0]..window[1]], b""]);
            }
            assert_eq!(hash_pieces(&pieces), expected(message), "len {len}");
        }
    }

    /// `compress` against `expected` for every block count around the kernels'
    /// loop boundaries, including the empty run.
    pub(crate) fn check_compress<W: Copy + Debug + PartialEq, const B: usize>(
        iv: [W; 8],
        compress: impl Fn(&mut [W; 8], &[[u8; B]]),
        expected: impl Fn(&mut [W; 8], &[[u8; B]]),
    ) {
        let blocks: Vec<[u8; B]> = (0..if cfg!(miri) { 5 } else { 40 })
            .map(|b| {
                core::array::from_fn(|i| ((b * B + i) as u32).wrapping_mul(2654435761) as u8 >> 1)
            })
            .collect();
        for n in 0..=blocks.len() {
            let mut expected_state = iv;
            let mut actual = iv;
            expected(&mut expected_state, &blocks[..n]);
            compress(&mut actual, &blocks[..n]);
            assert_eq!(actual, expected_state, "{n} blocks");
        }
    }

    /// `compress2` against two single compressions with `expected`, on edge
    /// and random blocks, from the IV and from the states so far.
    pub(crate) fn check_compress2<W: Copy + Debug + PartialEq, const B: usize>(
        iv: [W; 8],
        compress2: impl Fn(&mut [W; 8], &[u8; B], &mut [W; 8], &[u8; B]),
        expected: impl Fn(&mut [W; 8], &[[u8; B]]),
    ) {
        let mut rng = XorShift64::new(0x1234_5678_9abc_def0);
        let (mut a, mut b) = (iv, iv);
        for i in 0..if cfg!(miri) { 4 } else { 500 } {
            let mut random = || core::array::from_fn(|_| rng.next_u64() as u8);
            let (x, y) = match i {
                0 => ([0; B], [0xff; B]),
                1 => ([0xff; B], [0xff; B]),
                _ => (random(), random()),
            };
            let (mut expected_a, mut expected_b) = (a, b);
            expected(&mut expected_a, &[x]);
            expected(&mut expected_b, &[y]);
            compress2(&mut a, &x, &mut b, &y);
            assert_eq!(a, expected_a, "state a {i}");
            assert_eq!(b, expected_b, "state b {i}");
        }
    }

    /// Absorbing both HMAC key blocks at once leaves each hasher as a
    /// one-block update would.
    #[test]
    fn test_absorb_key_blocks_matches_updates() {
        macro_rules! check {
            ($hasher:ident, $block_bytes:literal) => {
                let (ipad, opad) = ([0x36; $block_bytes], [0x5c; $block_bytes]);
                let (mut inner, mut outer) = ($hasher::new(), $hasher::new());
                inner.absorb_key_blocks(&ipad, &mut outer, &opad);
                assert_eq!(inner.finalize_to_vec(), $hasher::compute_to_vec(&ipad));
                assert_eq!(outer.finalize_to_vec(), $hasher::compute_to_vec(&opad));
            };
        }
        check!(Sha256, 64);
        check!(Sha512, 128);
    }

    /// FIPS 180-4 §5.1 padding of `tail` as the end of a message of
    /// `total_bits` bits: `0x80`, zeros, then the big-endian bit length in
    /// the last `L` bytes of the last block (one block when the tail plus
    /// nine (SHA-256) or seventeen (SHA-512) bytes fit, two otherwise).
    fn padded<const B: usize, const L: usize>(tail: &[u8], total_bits: u128) -> Vec<[u8; B]> {
        let blocks = (tail.len() + 1 + L).div_ceil(B);
        let mut out = vec![[0u8; B]; blocks];
        let flat = out.as_flattened_mut();
        flat[..tail.len()].copy_from_slice(tail);
        flat[tail.len()] = 0x80;
        let field = &mut flat[blocks * B - L..];
        field.copy_from_slice(&total_bits.to_be_bytes()[16 - L..]);
        out
    }

    /// Isolates the final-block construction: a hasher claiming `absorbed`
    /// bytes (state still the IV, so this is not a digest of a real long
    /// message) fed `tail` must finalize exactly like compressing the
    /// FIPS-padded tail carrying the bit length of the whole message from the
    /// same IV. Absorbed lengths put the bit count past 2^32 (both) and past
    /// 2^64 (SHA-512's high length word); tails of 0, `B - L - 1` (last byte
    /// that still fits one final block) and `B - L` (forces the second padding
    /// block) bytes, plus a whole block. Real-message digests are covered by
    /// the RustCrypto comparisons in `sha256`/`sha512`.
    #[test]
    fn test_length_field_encodes_total_bits_past_word_boundaries() {
        let tail = |n: usize| -> Vec<u8> { (0..n).map(|i| (i * 7 + 1) as u8).collect() };

        for absorbed in [1u64 << 30, 1u64 << 32, 1u64 << 61] {
            for tail in [tail(0), tail(64 - 8 - 1), tail(64 - 8), tail(64)] {
                let mut hasher = Sha256::with_absorbed_len(absorbed);
                hasher.update(&tail);
                let total_bits = (u128::from(absorbed) + tail.len() as u128) * 8;
                let mut state = crate::sha256::IV;
                sha2::block_api::compress256(&mut state, &padded::<64, 8>(&tail, total_bits));
                let expected: Vec<u8> = state.iter().flat_map(|w| w.to_be_bytes()).collect();
                assert_eq!(
                    hasher.finalize_to_vec(),
                    expected,
                    "sha256 absorbed {absorbed} tail {}",
                    tail.len()
                );
            }
        }

        for absorbed in [1u128 << 30, 1u128 << 61, 1u128 << 64] {
            for tail in [tail(0), tail(128 - 16 - 1), tail(128 - 16), tail(128)] {
                let mut hasher = Sha512::with_absorbed_len(absorbed);
                hasher.update(&tail);
                let total_bits = (absorbed + tail.len() as u128) * 8;
                let mut state = crate::sha512::IV;
                sha2::block_api::compress512(&mut state, &padded::<128, 16>(&tail, total_bits));
                let expected: Vec<u8> = state.iter().flat_map(|w| w.to_be_bytes()).collect();
                assert_eq!(
                    hasher.finalize_to_vec(),
                    expected,
                    "sha512 absorbed {absorbed} tail {}",
                    tail.len()
                );
            }
        }
    }
}
