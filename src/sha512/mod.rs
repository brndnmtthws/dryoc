//! # SHA-512 hash algorithm
//!
//! Use [`Sha512`] to fingerprint data or match a protocol that requires
//! SHA-512. It produces a 64-byte digest. Compare it with a trusted digest to
//! check the data; use [`Auth`](crate::auth::Auth) to authenticate a message
//! with a shared secret key.
//!
//! ## Example
//!
//! ```
//! use dryoc::sha512::{Digest, Sha512};
//!
//! let digest: Digest = Sha512::compute(b"file contents");
//! ```
use crate::constants::CRYPTO_HASH_SHA512_BYTES;
use crate::sha2::sha2_hasher;
use crate::types::*;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod sha512_aarch64;

/// Type alias for a SHA-512 digest.
pub type Digest = StackByteArray<CRYPTO_HASH_SHA512_BYTES>;

const BLOCK_BYTES: usize = 128;

pub(crate) const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Compresses whole blocks into `state`, using the hardware SHA-512
/// instructions on AArch64, or AVX and BMI on x86-64, when the running CPU has
/// them.
///
/// Out of line at opt-level `z` (with the kernels it calls at `z`, `s` and
/// `2`), which adds no copy: they only get `&mut` to the hasher's own state
/// or to `compute_into_bytes`' wiped local, and `&` to the blocks.
#[inline]
fn compress(state: &mut [u64; 8], blocks: &[[u8; BLOCK_BYTES]]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if let Some(sha3) = crate::aarch64::Sha3::new() {
        sha512_aarch64::compress(sha3, state, blocks);
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    if let (Some(avx2), Some(bmi)) = (crate::x86_64::Avx2::new(), crate::x86_64::Bmi::new()) {
        crate::sha2::sha2_x86_64::compress512(avx2, bmi, state, blocks);
        return;
    }
    crate::sha2::sha2_soft::compress512(state, blocks);
}

/// Compresses `a` into `sa` and `b` into `sb`, interleaved where a kernel can
/// do that. Like [`compress`], it only gets references to secret state.
#[inline]
fn compress2(sa: &mut [u64; 8], a: &[u8; BLOCK_BYTES], sb: &mut [u64; 8], b: &[u8; BLOCK_BYTES]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if let Some(sha3) = crate::aarch64::Sha3::new() {
        sha512_aarch64::compress2(sha3, sa, a, sb, b);
        return;
    }
    compress(sa, core::slice::from_ref(a));
    compress(sb, core::slice::from_ref(b));
}

sha2_hasher! {
    /// SHA-512 hasher.
    ///
    /// Buffers input into 128-byte blocks and uses hardware SHA-512 instructions
    /// where available. The state and any buffered input are wiped when the
    /// hasher is dropped.
    pub struct Sha512;
    algorithm: "SHA-512",
    word: u64,
    length: u128,
    block_bytes: BLOCK_BYTES,
    digest_bytes: CRYPTO_HASH_SHA512_BYTES,
    iv: IV,
    compress: compress,
    compress2: compress2,
    wipe_words: zeroize_u64s,
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use sha2::Digest as _;

    use super::*;
    use crate::sha2::tests as shared;
    use crate::test_prelude::*;
    use crate::utils::test_util::hex;

    fn hash_pieces(pieces: &[&[u8]]) -> Vec<u8> {
        let mut hasher = Sha512::new();
        for piece in pieces {
            hasher.update(*piece);
        }
        hasher.finalize_to_vec()
    }

    fn reference(message: &[u8]) -> Vec<u8> {
        sha2::Sha512::digest(message).to_vec()
    }

    /// FIPS 180-2 test vectors, including the 112-byte message whose padding
    /// needs a second block.
    #[test]
    fn test_sha512_known_answers() {
        assert_eq!(
            Sha512::compute_to_vec(b""),
            hex(concat!(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce",
                "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            ))
        );
        assert_eq!(
            Sha512::compute_to_vec(b"abc"),
            hex(concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            ))
        );
        assert_eq!(
            Sha512::compute_to_vec(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                  ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            hex(concat!(
                "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018",
                "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
            ))
        );
    }

    #[test]
    fn test_sha512_matches_sha2_for_all_lengths_and_chunkings() {
        shared::check_lengths_and_chunkings(
            BLOCK_BYTES,
            Sha512::compute_to_vec,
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
        shared::check_compress(IV, compress, sha2::block_api::compress512);
    }

    #[test]
    fn test_compress2_matches_compress() {
        shared::check_compress2(IV, compress2, sha2::block_api::compress512);
    }

    #[cfg(dryoc_native_tests)]
    #[test]
    fn test_sha512_matches_libsodium() {
        use crate::native_test_util::HashSha512State;
        use crate::rng::randombytes_buf;

        let mut their_state = HashSha512State::new();
        let mut our_state = Sha512::new();

        for _ in 0..10 {
            let r = randombytes_buf(64);
            their_state.update(&r);
            our_state.update(&r);
        }

        let their_digest = their_state.finalize();
        let our_digest = our_state.finalize_to_vec();

        assert_eq!(their_digest.as_slice(), our_digest);
    }
}
