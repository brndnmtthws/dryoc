//! # dryoc: Don't Roll Your Own Crypto™[^1]
//!
//! dryoc is a pure-Rust library for encrypting messages, signing files, and
//! verifying passwords. Its high-level APIs handle details that are easy to
//! get wrong. For example, the shared-key envelope generates a fresh random
//! number (a *nonce*) for each message and stores it with the encrypted data.
//!
//! dryoc includes fast native SIMD implementations for ARM64 and x86-64.
//! To resist timing attacks, dryoc compares message authentication tags in
//! constant time.
//! See the [benchmarks](https://github.com/brndnmtthws/dryoc/blob/main/BENCHMARKS.md)
//! for comparisons with libsodium on both architectures.
//!
//! The high-level API is called *Rustaceous* in these docs. Start there unless
//! you are porting libsodium code or need its byte-oriented [Classic API](classic).
//! Check the format before exchanging messages with another application: not
//! every dryoc format is a libsodium format.
//!
//! ## Encrypt a message with a shared key
//!
//! Generate a secret key once. Anyone with that key can open messages and
//! send new ones, so keep it separate from the envelopes you send or store.
//!
//! ```
//! # #[cfg(feature = "alloc")]
//! # {
//! use dryoc::dryocaead::{DryocAeadEnvelope, Key};
//! use dryoc::types::NewByteArray;
//!
//! let key = Key::generate();
//! let message = b"Hello, world!";
//! let envelope = DryocAeadEnvelope::seal_to_vecbox(message, None, &key)?;
//! let plaintext = envelope.open_to_vec(None, &key)?;
//! assert_eq!(plaintext.as_slice(), message);
//! # }
//! # Ok::<(), dryoc::Error>(())
//! ```
//!
//! Opening an envelope fails if the key is wrong or the encrypted message has
//! been changed. See [`dryocaead`] to bind a message to a particular record,
//! or [`dryocsecretbox`] if the recipient expects libsodium’s `secretbox`
//! format.
//!
//! ## Which API should I use?
//!
//! - **Send a private message to one recipient:** use [`dryocsealedbox`] if
//!   their software supports dryoc’s sealed-box format. Get a trusted copy of
//!   their X-Wing public key. Anyone with that key can send a message, so the
//!   box does not identify the sender. For libsodium’s sealed-box format, use
//!   [`DryocBox::seal`](dryocbox::DryocBox::seal). For libsodium boxes that
//!   authenticate the sender to the recipient, use
//!   [`DryocBox::encrypt`](dryocbox::DryocBox::encrypt). Both `DryocBox`
//!   formats rely on X25519 and lack post-quantum protection, so creating new
//!   boxes with them is [deprecated](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#deprecated-in-22).
//! - **Encrypt a file in chunks:** [`dryocstream`] checks each chunk in order.
//!   Check for the final tag before treating the file as complete.
//! - **Let others verify a file you publish:** [`sign`] provides digital
//!   signatures. Readers need a trusted copy of your public key. For new
//!   applications, prefer [`sign::mldsa65`] when your protocol allows it. dryoc
//!   also supports [`sign::mldsa87`], [`slh_dsa`] and libsodium's Ed25519
//!   signature format, though signing with Ed25519 is deprecated.
//! - **Check a message without hiding it:** use [`auth`] if you share a secret
//!   key. For a fingerprint that anyone can compute, use [`generichash`]. An
//!   unkeyed hash alone doesn’t prove who sent the message.
#![cfg_attr(
    feature = "alloc",
    doc = "- **Verify a password at sign-in:** use [`pwhash`] to store a salted password hash, \
           not the password itself. Fast file hashes are unsuitable for passwords."
)]
//!
//! If you’re implementing an existing protocol, use the algorithms it
//! specifies. See [`kdf`] and [`hkdf`] to derive keys, [`kx`] for libsodium's
//! X25519 session keys, [`kem`] for X-Wing and ML-KEM-768, and [`hmac`],
//! [`sha256`], [`sha512`], [`sha3`], or [`xof`] for specific authentication
//! and hash functions. See the [post-quantum migration guide](https://github.com/brndnmtthws/dryoc/blob/main/POST_QUANTUM.md)
//! for key rotation and NIST transition dates. To upgrade HTTPS, follow your
//! TLS provider’s guidance rather than building a handshake from these APIs.
//!
//! ## Cargo Features
//!
//! Requires Rust 1.89 or newer. With no default features, core operations
//! work with fixed-size arrays and caller-provided buffers. Enable `alloc`
//! to use methods that return a `Vec`, including the quick start above.
//!
//! | Feature | Default | Description |
//! |-|-|-|
//! | `std` | Yes | Enables `alloc`, runtime CPU detection, and `Error::Io`. |
//! | `alloc` | With `std` | Heap-allocating APIs (`Vec<u8>` conversions, `VecBox` types, `pwhash`). |
//! | `protected` | Yes | Page-aligned, locked memory allocations on Unix/Windows. Includes the `PageAlignedAllocator` implementation of `std::alloc::Allocator` on Rust 1.100+. |
//! | `base64` | Yes | Password-hash string formatting helpers. |
//! | `serde` | Yes | Serde serialization support for keys, nonces, and containers. |
//! | `wincode_0_6` | No | `wincode` 0.6 `SchemaRead`/`SchemaWrite` impls for the `Vec`-backed `DryocBox`, `DryocSecretBox`, and `DryocAead` box and envelope types. |
//! | `simd_backend` | No | Portable SIMD on nightly: replaces the native BLAKE2b implementation, and serves Argon2, Poly1305 and XSalsa20 where they have no native kernel. Not needed for native SIMD. |
//! | `nightly` | No | Nightly compiler features for portable SIMD and documentation feature annotations. |
//!
//! ## Security Notes
//!
//! dryoc has **not** had an independent security audit. Using standard
//! algorithms does not, by itself, make a product FIPS validated or CNSA
//! compliant. See [`unsafe_code`] for the inventory of non-test `unsafe` code
//! and its safety requirements.
//!
//! [^1]: Not actually trademarked.
#![no_std]
#![cfg_attr(feature = "nightly", feature(doc_cfg))]
#![cfg_attr(
    all(feature = "simd_backend", feature = "nightly"),
    feature(portable_simd)
)]
#![cfg_attr(all(test, feature = "nightly"), feature(test))]

#[cfg(any(feature = "alloc", test))]
#[macro_use]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

/// Whether an x86 CPU feature is available: detected at runtime with the
/// `std` feature, and taken from the compile-time target features (for
/// example `-C target-feature=+avx2`) without it. A `true` result therefore
/// always means the running CPU supports the feature.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! has_x86_feature {
    ($feature:tt) => {{
        #[cfg(feature = "std")]
        let detected = std::arch::is_x86_feature_detected!($feature);
        #[cfg(not(feature = "std"))]
        let detected = cfg!(target_feature = $feature);
        detected
    }};
}

/// Whether an AArch64 CPU feature is available, detected the same way as
/// `has_x86_feature!`.
#[cfg(target_arch = "aarch64")]
macro_rules! has_aarch64_feature {
    ($feature:tt) => {{
        #[cfg(feature = "std")]
        let detected = std::arch::is_aarch64_feature_detected!($feature);
        #[cfg(not(feature = "std"))]
        let detected = cfg!(target_feature = $feature);
        detected
    }};
}

#[macro_use]
mod error;
#[cfg(feature = "wincode_0_6")]
#[macro_use]
mod wincode_schema;

/// The `alloc` prelude items that the standard prelude would provide, for
/// unit tests in this `no_std` crate.
#[cfg(test)]
mod test_prelude {
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
}
#[cfg(any(
    all(feature = "protected", any(unix, windows)),
    all(doc, not(doctest), feature = "std")
))]
#[cfg_attr(all(feature = "nightly", doc), doc(cfg(feature = "protected")))]
pub mod protected;
#[cfg(test)]
#[path = "../tests/support/vectors.rs"]
mod test_vectors;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod aarch64;
#[cfg(feature = "alloc")]
mod argon2;
mod blake2b;
#[cfg(feature = "serde")]
mod bytes_serde;
mod chacha20;
mod constant_time;
mod edwards25519;
mod fe25519;
mod keccak;
mod mldsa;
mod mlkem;
#[cfg(all(test, dryoc_native_tests))]
mod native_test_util;
#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
mod neon;
mod poly1305;
mod salsa20;
mod scalarmult_curve25519;
mod sha2;
mod siphash24;
mod stream;
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod wasm32;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;
#[cfg(target_arch = "x86_64")]
mod x86_64;

pub mod classic {
    //! # Classic API
    //!
    //! Use these functions when porting libsodium code or working with its
    //! message formats. They take byte arrays and slices. When encrypting,
    //! never reuse a nonce with the same key. To open a message, use the
    //! nonce it was encrypted with. For new code, start with the [high-level
    //! APIs](crate#which-api-should-i-use). They include a [shared-key
    //! envelope](crate::dryocaead) that manages nonces for you.
    pub(crate) mod crypto_aead_chacha20poly1305_impl;
    pub(crate) mod crypto_auth_hmac_impl;
    mod crypto_secretbox_impl;
    mod generichash_blake2b;

    pub mod crypto_aead_chacha20poly1305_ietf;
    pub mod crypto_aead_xchacha20poly1305_ietf;
    pub mod crypto_auth;
    pub mod crypto_auth_hmacsha256;
    pub mod crypto_auth_hmacsha512;
    pub mod crypto_auth_hmacsha512256;
    pub mod crypto_box;
    /// # Core cryptography functions
    pub mod crypto_core;
    pub mod crypto_generichash;
    /// Hash functions
    pub mod crypto_hash;
    pub mod crypto_kdf;
    pub mod crypto_kem;
    pub mod crypto_kem_mlkem768;
    pub mod crypto_kem_xwing;
    pub mod crypto_kx;
    pub mod crypto_onetimeauth;
    #[cfg(feature = "alloc")]
    #[cfg_attr(all(feature = "nightly", doc), doc(cfg(feature = "alloc")))]
    pub mod crypto_pwhash;
    pub mod crypto_secretbox;
    pub mod crypto_secretstream_xchacha20poly1305;
    pub mod crypto_shorthash;
    pub mod crypto_sign;
    pub mod crypto_sign_ed25519;
    pub mod crypto_xof;
}

pub mod auth;
/// Key, nonce, tag, and message sizes for the supported algorithms.
pub mod constants;
pub mod dryocaead;
pub mod dryocbox;
pub mod dryocsealedbox;
pub mod dryocsecretbox;
pub mod dryocstream;
pub mod generichash;
pub mod hkdf;
pub mod hmac;
pub mod kdf;
pub mod kem;
pub mod keypair;
pub mod kx;
pub mod onetimeauth;
pub mod precalc;
#[cfg(feature = "alloc")]
#[cfg_attr(all(feature = "nightly", doc), doc(cfg(feature = "alloc")))]
pub mod pwhash;
/// Random bytes for keys and other values that must be unpredictable.
pub mod rng;
pub mod sha256;
pub mod sha3;
pub mod sha512;
pub mod sign;
pub mod slh_dsa;
/// Byte arrays and traits shared by the high-level APIs. Import
/// [`NewByteArray`](types::NewByteArray) to generate a random fixed-size key
/// with `Key::generate()`; a zero-filled buffer is not a fresh key.
pub mod types;
pub mod unsafe_code;
/// Increment a little-endian counter in place.
pub mod utils;
pub mod xof;

pub use error::{Error, ErrorContext, LengthConstraint, ValueConstraint};
