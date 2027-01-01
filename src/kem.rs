//! # Key encapsulation
//!
//! Use a key encapsulation mechanism (KEM) when your protocol needs to
//! establish a fresh shared secret for a recipient. The sender uses the
//! recipient's trusted public key to [`encapsulate`] a secret and sends only
//! the resulting ciphertext. Only the recipient needs a key pair: they use
//! their secret key to recover the shared secret.
//!
//! A KEM does not encrypt your message or authenticate the sender. Use your
//! protocol's key derivation and authenticated encryption with the shared
//! secret. If you just need to encrypt a message without authenticating the
//! sender and both sides can use dryoc's format, use
//! [`DryocSealedBox`](crate::dryocsealedbox::DryocSealedBox) instead.
//!
//! Pick the KEM your protocol and peer require. The top-level API uses
//! [X-Wing](self::xwing), the KEM behind libsodium's `crypto_kem_*` functions.
//! Use [`mlkem768`] when your protocol specifies ML-KEM-768 (FIPS 203)
//! directly or your policy requires NIST-approved key establishment. NIST
//! does not yet accept X-Wing as an approved hybrid; see the
//! [NIST transition dates](https://github.com/brndnmtthws/dryoc/blob/main/POST_QUANTUM.md#nist-transition-dates).
//!
//! ## Establish a shared secret with X-Wing
//!
//! ```
//! use dryoc::kem::{Ciphertext, SharedSecret, StackKeyPair, encapsulate};
//!
//! let recipient = StackKeyPair::generate();
//!
//! // The sender gets the recipient's public key through a trusted channel.
//! // Send the encapsulation, not the shared secret.
//! let (encapsulation, sender_secret): (Ciphertext, SharedSecret) =
//!     encapsulate(&recipient.public_key).expect("encapsulation failed");
//!
//! let recipient_secret: SharedSecret = recipient
//!     .decapsulate(&encapsulation)
//!     .expect("decapsulation failed");
//! assert_eq!(sender_secret, recipient_secret);
//! ```
//!
//! ## Protocol details
//!
//! A successful [`KeyPair::decapsulate`] call does not confirm that the
//! sender has the same secret. Use your protocol's authentication or key
//! confirmation step to check that the keys match.
//!
//! X-Wing combines ML-KEM-768 and X25519. Under the construction's
//! assumptions, it preserves classical security if ML-KEM-768 fails and
//! adds post-quantum protection from ML-KEM-768. X25519 is not a second
//! post-quantum defense if ML-KEM-768 is broken.
#![cfg_attr(
    feature = "protected",
    doc = "# Protected memory\n\nEvery function is generic over its key, ciphertext and secret \
           types, so secret keys and shared secrets can live in locked memory; see [`protected`] \
           (with the `protected` feature)."
)]

/// Generates one algorithm's typed API from its Classic functions.
macro_rules! kem_api {
    (
        algorithm = $algo:literal,
        public_key_bytes = $pk_bytes:ident,
        secret_key_bytes = $sk_bytes:ident,
        ciphertext_bytes = $ct_bytes:ident,
        shared_secret_bytes = $ss_bytes:ident,
        seed_bytes = $seed_bytes:ident,
        seed_keypair = $seed_keypair:ident,
        public_key_of = $public_key_of:ident,
        enc = $enc:ident,
        dec = $dec:ident,
    ) => {
        use core::fmt;

        #[cfg(feature = "serde")]
        use serde::{Deserialize, Serialize};
        use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

        use crate::error::Error;
        use crate::rng::copy_randombytes;
        use crate::types::*;

        #[doc = concat!("Stack-allocated ", $algo, " public key.")]
        pub type PublicKey = StackByteArray<{ $pk_bytes }>;
        #[doc = concat!("Stack-allocated ", $algo, " secret key.")]
        pub type SecretKey = StackByteArray<{ $sk_bytes }>;
        #[doc = concat!("Stack-allocated ", $algo, " ciphertext.")]
        pub type Ciphertext = StackByteArray<{ $ct_bytes }>;
        #[doc = concat!("Stack-allocated ", $algo, " shared secret.")]
        pub type SharedSecret = StackByteArray<{ $ss_bytes }>;
        #[doc = concat!("Stack-allocated ", $algo, " key-generation seed.")]
        pub type Seed = StackByteArray<{ $seed_bytes }>;
        /// Stack-allocated key pair.
        pub type StackKeyPair = KeyPair<PublicKey, SecretKey>;

        #[derive(Zeroize, ZeroizeOnDrop, Clone)]
        #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
        #[doc = concat!("An ", $algo, " key pair.")]
        pub struct KeyPair<
            PublicKey: ByteArray<{ $pk_bytes }> + Zeroize,
            SecretKey: ByteArray<{ $sk_bytes }> + Zeroize,
        > {
            /// Public key, shared with senders.
            pub public_key: PublicKey,
            /// Secret key.
            pub secret_key: SecretKey,
        }

        impl<
            PublicKey: ByteArray<{ $pk_bytes }> + Zeroize,
            SecretKey: ByteArray<{ $sk_bytes }> + Zeroize,
        > fmt::Debug for KeyPair<PublicKey, SecretKey>
        {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("KeyPair")
                    .field("public_key", &"[REDACTED]")
                    .field("secret_key", &"[REDACTED]")
                    .finish()
            }
        }

        impl<
            PublicKey: NewByteArray<{ $pk_bytes }> + Zeroize,
            SecretKey: NewByteArray<{ $sk_bytes }> + Zeroize,
        > KeyPair<PublicKey, SecretKey>
        {
            /// Generates a random key pair.
            #[must_use]
            pub fn generate() -> Self {
                let mut seed = Zeroizing::new([0u8; $seed_bytes]);
                copy_randombytes(seed.as_mut_slice());
                Self::from_seed(&*seed)
            }

            /// Deterministically derives a key pair from `seed`.
            #[must_use]
            pub fn from_seed<Seed: ByteArray<{ $seed_bytes }>>(seed: &Seed) -> Self {
                let mut public_key = PublicKey::new_byte_array();
                let mut secret_key = SecretKey::new_byte_array();
                $seed_keypair(
                    public_key.as_mut_array(),
                    secret_key.as_mut_array(),
                    seed.as_array(),
                );
                Self {
                    public_key,
                    secret_key,
                }
            }
        }

        impl<
            PublicKey: NewByteArray<{ $pk_bytes }> + Zeroize,
            SecretKey: ByteArray<{ $sk_bytes }> + Zeroize,
        > KeyPair<PublicKey, SecretKey>
        {
            /// Returns the key pair for `secret_key`, deriving its public key.
            #[must_use]
            pub fn from_secret_key(secret_key: SecretKey) -> Self {
                let mut public_key = PublicKey::new_byte_array();
                $public_key_of(public_key.as_mut_array(), secret_key.as_array());
                Self {
                    public_key,
                    secret_key,
                }
            }
        }

        impl<
            PublicKey: ByteArray<{ $pk_bytes }> + Zeroize,
            SecretKey: ByteArray<{ $sk_bytes }> + Zeroize,
        > KeyPair<PublicKey, SecretKey>
        {
            /// Recovers the shared secret that `ciphertext` encapsulates for
            /// this key pair.
            ///
            /// A ciphertext that was not created for this key pair yields an
            /// unrelated pseudorandom secret rather than an error, so the
            /// result reveals nothing about why it differs.
            ///
            /// # Errors
            ///
            /// For X-Wing, returns [`Error::InvalidKey`] if the X25519 part
            /// of `ciphertext` is a low-order point. ML-KEM-768 decapsulation
            /// does not fail.
            pub fn decapsulate<
                SharedSecret: NewByteArray<{ $ss_bytes }>,
                Ciphertext: ByteArray<{ $ct_bytes }>,
            >(
                &self,
                ciphertext: &Ciphertext,
            ) -> Result<SharedSecret, Error> {
                let mut shared_secret = SharedSecret::new_byte_array();
                $dec(
                    shared_secret.as_mut_array(),
                    ciphertext.as_array(),
                    self.secret_key.as_array(),
                )?;
                Ok(shared_secret)
            }
        }

        #[doc = concat!(
                    "Creates a random shared secret for `public_key`, returning the ", $algo,
                    "\nciphertext to send to its owner and the shared secret."
                )]
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidKey`] if `public_key` is not a valid public
        /// key.
        pub fn encapsulate<
            Ciphertext: NewByteArray<{ $ct_bytes }>,
            SharedSecret: NewByteArray<{ $ss_bytes }>,
            PublicKey: ByteArray<{ $pk_bytes }>,
        >(
            public_key: &PublicKey,
        ) -> Result<(Ciphertext, SharedSecret), Error> {
            let mut ciphertext = Ciphertext::new_byte_array();
            let mut shared_secret = SharedSecret::new_byte_array();
            $enc(
                ciphertext.as_mut_array(),
                shared_secret.as_mut_array(),
                public_key.as_array(),
            )?;
            Ok((ciphertext, shared_secret))
        }

        #[cfg(any(all(feature = "protected", any(unix, windows)), all(doc, not(doctest), feature = "std")))]
        #[cfg_attr(all(feature = "nightly", doc), doc(cfg(feature = "protected")))]
        pub mod protected {
            //! # Protected memory type aliases
            //!
            //! Heap-allocated, page-aligned keys and secrets for use with
            //! protected memory. [`encapsulate`](super::encapsulate) and
            //! [`KeyPair::decapsulate`](super::KeyPair::decapsulate) return
            //! any of these output types.
            use super::*;
            pub use crate::protected::*;

            /// Heap-allocated public key.
            pub type PublicKey = HeapByteArray<{ $pk_bytes }>;
            /// Heap-allocated secret key.
            pub type SecretKey = HeapByteArray<{ $sk_bytes }>;
            /// Heap-allocated shared secret.
            pub type SharedSecret = HeapByteArray<{ $ss_bytes }>;
            /// Locked key pair.
            pub type LockedKeyPair = KeyPair<Locked<PublicKey>, Locked<SecretKey>>;
            /// Locked, read-only key pair.
            pub type LockedROKeyPair = KeyPair<LockedRO<PublicKey>, LockedRO<SecretKey>>;

            /// Returns a locked, randomly generated public and secret key.
            fn generate_locked_parts() -> Result<(Locked<PublicKey>, Locked<SecretKey>), Error> {
                let mut seed = HeapByteArray::<{ $seed_bytes }>::new_locked()?;
                copy_randombytes(seed.as_mut_slice());
                let mut public_key = PublicKey::new_locked()?;
                let mut secret_key = SecretKey::new_locked()?;
                $seed_keypair(
                    public_key.as_mut_array(),
                    secret_key.as_mut_array(),
                    seed.as_array(),
                );
                Ok((public_key, secret_key))
            }

            impl LockedKeyPair {
                /// Returns a new randomly generated locked key pair.
                ///
                /// # Errors
                ///
                /// Returns [`Error::Io`] if an allocation cannot be locked.
                pub fn generate_locked_keypair() -> Result<Self, Error> {
                    let (public_key, secret_key) = generate_locked_parts()?;
                    Ok(Self {
                        public_key,
                        secret_key,
                    })
                }
            }

            impl LockedROKeyPair {
                /// Returns a new randomly generated locked, read-only key pair.
                ///
                /// # Errors
                ///
                /// Returns [`Error::Io`] if an allocation cannot be locked or
                /// made read-only.
                pub fn generate_readonly_locked_keypair() -> Result<Self, Error> {
                    let (public_key, secret_key) = generate_locked_parts()?;
                    Ok(Self {
                        public_key: public_key.mprotect_readonly()?,
                        secret_key: secret_key.mprotect_readonly()?,
                    })
                }
            }
        }
    };
}

pub mod xwing {
    //! # X-Wing (ML-KEM-768 + X25519)
    //!
    //! The hybrid KEM behind libsodium's `crypto_kem_*` functions; see
    //! [`crate::classic::crypto_kem_xwing`] for the construction. X-Wing
    //! hedges across ML-KEM-768 and X25519; X25519 does not add a second
    //! post-quantum defense if ML-KEM-768 fails. The secret key is a 32-byte
    //! seed.
    use crate::classic::crypto_kem_xwing::{
        crypto_kem_xwing_dec, crypto_kem_xwing_enc, crypto_kem_xwing_seed_keypair_inplace,
    };
    use crate::constants::{
        CRYPTO_KEM_XWING_CIPHERTEXTBYTES, CRYPTO_KEM_XWING_PUBLICKEYBYTES,
        CRYPTO_KEM_XWING_SECRETKEYBYTES, CRYPTO_KEM_XWING_SEEDBYTES,
        CRYPTO_KEM_XWING_SHAREDSECRETBYTES,
    };

    kem_api! {
        algorithm = "X-Wing",
        public_key_bytes = CRYPTO_KEM_XWING_PUBLICKEYBYTES,
        secret_key_bytes = CRYPTO_KEM_XWING_SECRETKEYBYTES,
        ciphertext_bytes = CRYPTO_KEM_XWING_CIPHERTEXTBYTES,
        shared_secret_bytes = CRYPTO_KEM_XWING_SHAREDSECRETBYTES,
        seed_bytes = CRYPTO_KEM_XWING_SEEDBYTES,
        seed_keypair = crypto_kem_xwing_seed_keypair_inplace,
        public_key_of = public_key_of,
        enc = crypto_kem_xwing_enc,
        dec = crypto_kem_xwing_dec,
    }

    /// The secret key is the seed.
    fn public_key_of(
        public_key: &mut [u8; CRYPTO_KEM_XWING_PUBLICKEYBYTES],
        secret_key: &[u8; CRYPTO_KEM_XWING_SECRETKEYBYTES],
    ) {
        let mut copy = Zeroizing::new([0u8; CRYPTO_KEM_XWING_SECRETKEYBYTES]);
        crypto_kem_xwing_seed_keypair_inplace(public_key, &mut copy, secret_key);
    }
}

pub mod mlkem768 {
    //! # ML-KEM-768
    //!
    //! Use ML-KEM-768 alone when your protocol specifies it (FIPS 203).
    //! See [`crate::classic::crypto_kem_mlkem768`] for the Classic API or
    //! [`super::xwing`] for the hybrid. The secret key is the FIPS 203 expanded
    //! decapsulation key, which contains the public key.
    use crate::classic::crypto_kem_mlkem768::{
        crypto_kem_mlkem768_dec, crypto_kem_mlkem768_enc, crypto_kem_mlkem768_seed_keypair_inplace,
    };
    use crate::constants::{
        CRYPTO_KEM_MLKEM768_CIPHERTEXTBYTES, CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES,
        CRYPTO_KEM_MLKEM768_SECRETKEYBYTES, CRYPTO_KEM_MLKEM768_SEEDBYTES,
        CRYPTO_KEM_MLKEM768_SHAREDSECRETBYTES,
    };

    kem_api! {
        algorithm = "ML-KEM-768",
        public_key_bytes = CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES,
        secret_key_bytes = CRYPTO_KEM_MLKEM768_SECRETKEYBYTES,
        ciphertext_bytes = CRYPTO_KEM_MLKEM768_CIPHERTEXTBYTES,
        shared_secret_bytes = CRYPTO_KEM_MLKEM768_SHAREDSECRETBYTES,
        seed_bytes = CRYPTO_KEM_MLKEM768_SEEDBYTES,
        seed_keypair = crypto_kem_mlkem768_seed_keypair_inplace,
        public_key_of = public_key_of,
        enc = crypto_kem_mlkem768_enc,
        dec = dec,
    }

    /// Copies the public key out of the expanded secret key.
    fn public_key_of(
        public_key: &mut [u8; CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES],
        secret_key: &[u8; CRYPTO_KEM_MLKEM768_SECRETKEYBYTES],
    ) {
        const OFFSET: usize =
            CRYPTO_KEM_MLKEM768_SECRETKEYBYTES - CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES - 64;
        public_key.copy_from_slice(&secret_key[OFFSET..][..CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES]);
    }

    /// `crypto_kem_mlkem768_dec`, which does not fail.
    fn dec(
        shared_secret: &mut [u8; CRYPTO_KEM_MLKEM768_SHAREDSECRETBYTES],
        ciphertext: &[u8; CRYPTO_KEM_MLKEM768_CIPHERTEXTBYTES],
        secret_key: &[u8; CRYPTO_KEM_MLKEM768_SECRETKEYBYTES],
    ) -> Result<(), Error> {
        crypto_kem_mlkem768_dec(shared_secret, ciphertext, secret_key);
        Ok(())
    }
}

pub use xwing::*;
