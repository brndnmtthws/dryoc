//! # SHA-256 hash algorithm
//!
//! Use [`Sha256`] to fingerprint data or match a protocol that requires
//! SHA-256. It produces a 32-byte digest. Compare it with a trusted digest to
//! check the data; use [`Auth`](crate::auth::Auth) to authenticate a message
//! with a shared secret key.
//!
//! ## Example
//!
//! ```
//! use dryoc::sha256::{Digest, Sha256};
//!
//! let mut hasher = Sha256::new();
//! hasher.update(b"first chunk of file contents");
//! hasher.update(b"next chunk of file contents");
//! let digest: Digest = hasher.finalize();
//! ```
use crate::constants::CRYPTO_HASH_SHA256_BYTES;
use crate::sha2::sha2_hasher;
use crate::types::*;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod sha256_aarch64;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod sha256_x86;

/// Type alias for SHA256 digest, provided for convenience.
pub type Digest = StackByteArray<CRYPTO_HASH_SHA256_BYTES>;

const BLOCK_BYTES: usize = 64;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Compresses whole blocks into `state`, using the hardware SHA-256
/// instructions, or AVX and BMI on x86-64, when the running CPU has them.
///
/// Out of line at opt-level `z` (with the kernels it calls at `z`, `s` and
/// `2`), which adds no copy: they only get `&mut` to the hasher's own state
/// or to `compute_into_bytes`' wiped local, and `&` to the blocks.
#[inline]
fn compress(state: &mut [u32; 8], blocks: &[[u8; BLOCK_BYTES]]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if let Some(sha2) = crate::aarch64::Sha2::new() {
        sha256_aarch64::compress(sha2, state, blocks);
        return;
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if let Some(sha) = crate::x86::Sha::new() {
        sha256_x86::compress(sha, state, blocks);
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if let (Some(avx2), Some(bmi)) = (crate::x86_64::Avx2::new(), crate::x86_64::Bmi::new()) {
        crate::sha2::sha2_x86_64::compress256(avx2, bmi, state, blocks);
        return;
    }
    crate::sha2::sha2_soft::compress256(state, blocks);
}

sha2_hasher! {
    /// SHA-256 hasher.
    ///
    /// Buffers input into 64-byte blocks and uses hardware SHA-256 instructions
    /// where available. The state and any buffered input are wiped when the
    /// hasher is dropped.
    pub struct Sha256;
    algorithm: "SHA-256",
    word: u32,
    word_bytes: 4,
    length: u64,
    length_bytes: 8,
    block_bytes: BLOCK_BYTES,
    digest_bytes: CRYPTO_HASH_SHA256_BYTES,
    iv: IV,
    compress: compress,
    wipe_words: zeroize_u32s,
}

impl Sha256 {
    /// [`Self::absorb_key_block`] of `a` into the fresh hasher `self` and of
    /// `b` into the fresh hasher `other` (the HMAC inner and outer key
    /// blocks), compressed together where the hardware path can interleave
    /// them (see `sha256_x86::compress2`). Both chaining states are compressed
    /// in place.
    #[inline]
    pub(crate) fn absorb_key_blocks(
        &mut self,
        a: &[u8; BLOCK_BYTES],
        other: &mut Self,
        b: &[u8; BLOCK_BYTES],
    ) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if let Some(sha) = crate::x86::Sha::new() {
            debug_assert!(self.len == 0 && self.buflen == 0);
            debug_assert!(other.len == 0 && other.buflen == 0);
            sha256_x86::compress2(sha, &mut self.state, a, &mut other.state, b);
            self.len = BLOCK_BYTES as u64;
            other.len = BLOCK_BYTES as u64;
            return;
        }
        self.absorb_key_block(a);
        other.absorb_key_block(b);
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use sha2::Digest as _;

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::hex;

    /// FIPS 180-2 test vectors, including the 56-byte message whose padding
    /// needs a second block.
    #[test]
    fn test_sha256_known_answers() {
        assert_eq!(
            Sha256::compute_to_vec(b""),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            Sha256::compute_to_vec(b"abc"),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            Sha256::compute_to_vec(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    /// Every buffer fill level and padding boundary, absorbed in one call and
    /// in irregular chunks, matches the `sha2` crate.
    #[test]
    fn test_sha256_matches_sha2_for_all_lengths_and_chunkings() {
        let message: Vec<u8> = (0..600u32).map(|i| (i * 31 % 251) as u8).collect();
        for len in (0..200).chain([255, 256, 257, 511, 512, 513, 599, 600]) {
            let expected = sha2::Sha256::digest(&message[..len]).to_vec();
            assert_eq!(
                Sha256::compute_to_vec(&message[..len]),
                expected,
                "len {len}"
            );

            let mut hasher = Sha256::new();
            let mut offset = 0;
            for chunk in [1usize, 7, 63, 64, 65, 100, 3].iter().cycle() {
                if offset >= len {
                    break;
                }
                let end = (offset + chunk).min(len);
                hasher.update(&message[offset..end]);
                offset = end;
            }
            assert_eq!(hasher.finalize_to_vec(), expected, "chunked len {len}");
        }
    }

    /// Empty updates at every buffer state and updates that end exactly on
    /// a block boundary from a partially filled buffer (1 + 63, 63 + 1), a
    /// whole block from an empty buffer, and finalization from both an empty
    /// and an almost-full buffer, against the `sha2` crate.
    #[test]
    fn test_empty_and_exact_fill_updates_match_sha2() {
        const B: usize = BLOCK_BYTES;
        let message: Vec<u8> = (0..3 * B as u32).map(|i| (i * 31 % 251) as u8).collect();
        for len in [B, B + 1, 2 * B, 2 * B + 1, 3 * B - 1, 3 * B] {
            let message = &message[..len];
            let mut cuts: Vec<usize> = [0, 1, B, 2 * B, 3 * B - 1, len]
                .into_iter()
                .filter(|&cut| cut <= len)
                .collect();
            cuts.dedup();
            let mut hasher = Sha256::new();
            hasher.update(b"");
            for window in cuts.windows(2) {
                hasher.update(&message[window[0]..window[1]]);
                hasher.update(b"");
            }
            assert_eq!(
                hasher.finalize_to_vec(),
                sha2::Sha256::digest(message).to_vec(),
                "len {len}"
            );
        }
    }

    /// The interleaved two-state compression gives the same states as two
    /// single compressions, from the IV and from the states so far.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn test_compress2_matches_compress() {
        let Some(sha) = crate::x86::Sha::new() else {
            return;
        };
        let mut rng = crate::utils::test_util::XorShift64::new(0x1234_5678_9abc_def0);
        let (mut a, mut b) = (IV, IV);
        for i in 0..if cfg!(miri) { 4 } else { 200 } {
            let mut block = || match i {
                0 => [0xff; BLOCK_BYTES],
                _ => core::array::from_fn(|_| rng.next_u64() as u8),
            };
            let (x, y) = (block(), block());
            let (mut expected_a, mut expected_b) = (a, b);
            sha2::block_api::compress256(&mut expected_a, &[x]);
            sha2::block_api::compress256(&mut expected_b, &[y]);
            sha256_x86::compress2(sha, &mut a, &x, &mut b, &y);
            assert_eq!(a, expected_a, "state a {i}");
            assert_eq!(b, expected_b, "state b {i}");
        }
        let (mut x, mut y) = (Sha256::new(), Sha256::new());
        x.absorb_key_blocks(&[0x36; BLOCK_BYTES], &mut y, &[0x5c; BLOCK_BYTES]);
        let (mut ex, mut ey) = (Sha256::new(), Sha256::new());
        ex.absorb_key_block(&[0x36; BLOCK_BYTES]);
        ey.absorb_key_block(&[0x5c; BLOCK_BYTES]);
        assert_eq!((x.state, x.len), (ex.state, ex.len));
        assert_eq!((y.state, y.len), (ey.state, ey.len));
    }

    /// The hardware loop agrees with the portable compression for every block
    /// count around its loop boundaries, including the empty run.
    #[cfg(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86",
        target_arch = "x86_64"
    ))]
    #[test]
    fn test_hw_compress_matches_portable() {
        #[cfg(target_arch = "aarch64")]
        use sha256_aarch64::compress;
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        use sha256_x86::compress;

        #[cfg(target_arch = "aarch64")]
        let token = crate::aarch64::Sha2::new();
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let token = crate::x86::Sha::new();
        let Some(token) = token else {
            return;
        };
        let blocks: Vec<[u8; 64]> = (0..if cfg!(miri) { 5 } else { 40u32 })
            .map(|b| {
                core::array::from_fn(|i| (b * 64 + i as u32).wrapping_mul(2654435761) as u8 >> 1)
            })
            .collect();
        for n in 0..=blocks.len() {
            let mut expected = IV;
            let mut actual = IV;
            sha2::block_api::compress256(&mut expected, &blocks[..n]);
            compress(token, &mut actual, &blocks[..n]);
            assert_eq!(actual, expected, "{n} blocks");
        }
    }
}
