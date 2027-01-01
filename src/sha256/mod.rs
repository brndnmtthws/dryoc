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

pub(crate) const IV: [u32; 8] = [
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

/// Compresses `a` into `sa` and `b` into `sb`, interleaved where a kernel can
/// do that. Like [`compress`], it only gets references to secret state.
#[inline]
fn compress2(sa: &mut [u32; 8], a: &[u8; BLOCK_BYTES], sb: &mut [u32; 8], b: &[u8; BLOCK_BYTES]) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if let Some(sha) = crate::x86::Sha::new() {
        sha256_x86::compress2(sha, sa, a, sb, b);
        return;
    }
    compress(sa, core::slice::from_ref(a));
    compress(sb, core::slice::from_ref(b));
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
    length: u64,
    block_bytes: BLOCK_BYTES,
    digest_bytes: CRYPTO_HASH_SHA256_BYTES,
    iv: IV,
    compress: compress,
    compress2: compress2,
    wipe_words: zeroize_u32s,
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use sha2::Digest as _;

    use super::*;
    use crate::sha2::tests as shared;
    use crate::test_prelude::*;
    use crate::utils::test_util::hex;

    fn hash_pieces(pieces: &[&[u8]]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        for piece in pieces {
            hasher.update(*piece);
        }
        hasher.finalize_to_vec()
    }

    fn reference(message: &[u8]) -> Vec<u8> {
        sha2::Sha256::digest(message).to_vec()
    }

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

    #[test]
    fn test_sha256_matches_sha2_for_all_lengths_and_chunkings() {
        shared::check_lengths_and_chunkings(
            BLOCK_BYTES,
            Sha256::compute_to_vec,
            hash_pieces,
            reference,
        );
    }

    #[test]
    fn test_empty_and_exact_fill_updates_match_sha2() {
        shared::check_empty_and_exact_fill_updates(BLOCK_BYTES, hash_pieces, reference);
    }

    /// Whichever kernels the running CPU selects.
    #[test]
    fn test_hw_compress_matches_portable() {
        shared::check_compress(IV, compress, sha2::block_api::compress256);
    }

    #[test]
    fn test_compress2_matches_compress() {
        shared::check_compress2(IV, compress2, sha2::block_api::compress256);
    }
}
