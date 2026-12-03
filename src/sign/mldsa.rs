macro_rules! mldsa_api {
    ($(#[$doc:meta])* $module:ident, $backend:ident, $k:literal, $l:literal) => {
        $(#[$doc])*
        pub mod $module {
            use core::fmt;

            use zeroize::{ZeroizeOnDrop, Zeroizing};

            use crate::error::{Error, ErrorContext};
            use crate::mldsa::{self, $backend as Backend};
            use crate::rng::copy_randombytes;
            use crate::types::{ByteArray, MutByteArray, NewByteArray, StackByteArray};

            /// Stack-allocated 32-byte secret seed for key generation and storage.
            pub type Seed = StackByteArray<32>;
            /// Stack-allocated public key in the FIPS 204 byte encoding.
            pub type PublicKey = StackByteArray<{ Backend::PK_LEN }>;
            /// Stack-allocated detached signature in the FIPS 204 byte encoding.
            pub type Signature = StackByteArray<{ Backend::SIG_LEN }>;

            /// A signing keypair with a cached expanded secret key.
            ///
            /// The seed and expanded secret key are wiped on drop. Export the
            /// seed with [`to_seed`](Self::to_seed) for storage and reconstruct
            /// the keypair with [`from_seed`](Self::from_seed).
            pub struct SigningKeyPair {
                seed: Seed,
                secret_key: mldsa::PrivateKey<$k, $l>,
                public_key: PublicKey,
            }

            // Every field already wipes its own storage on drop.
            impl ZeroizeOnDrop for SigningKeyPair {}

            impl fmt::Debug for SigningKeyPair {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct("SigningKeyPair").finish_non_exhaustive()
                }
            }

            impl SigningKeyPair {
                /// Generates a random signing keypair.
                ///
                /// # Panics
                ///
                /// Panics if the random number generator fails.
                #[must_use]
                pub fn generate() -> Self {
                    Self::from_seed(&Seed::generate())
                }

                /// Deterministically derives a signing keypair from a 32-byte `seed`.
                ///
                /// Use a fresh, uniformly random seed dedicated to this parameter set
                /// when creating a new keypair.
                #[must_use]
                pub fn from_seed(seed: &impl ByteArray<32>) -> Self {
                    let seed = seed.as_array();
                    let mut keypair = Self {
                        seed: Seed::from(seed),
                        secret_key: mldsa::PrivateKey::zero(),
                        public_key: PublicKey::new_byte_array(),
                    };
                    Backend::keygen(seed, keypair.public_key.as_mut_array(), &mut keypair.secret_key);
                    keypair
                }

                /// Returns a copy of the secret seed.
                #[must_use]
                pub fn to_seed(&self) -> Seed {
                    self.seed.clone()
                }

                /// Borrows the encoded public key.
                #[must_use]
                pub fn public_key(&self) -> &PublicKey {
                    &self.public_key
                }

                /// Signs `message` with fresh randomness and an empty context.
                ///
                /// Equivalent to calling [`sign_with_context`](Self::sign_with_context)
                /// with an empty context.
                ///
                /// # Errors
                ///
                /// Returns [`Error::InvalidState`] if signing reaches the attempt limit
                /// or [`Error::AllocationFailed`] if the matrix cache cannot be allocated
                /// (with `alloc`).
                ///
                /// # Panics
                ///
                /// Panics if the random number generator fails.
                pub fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
                    self.sign_with_context(message, &[])
                }

                /// Signs `message` with fresh randomness and a protocol-specific `context`.
                ///
                /// The verifier must supply the same context. It is not stored in the
                /// signature.
                ///
                /// With `alloc`, signing caches the public matrix on the heap for this
                /// call (30 KiB for ML-DSA-65, 56 KiB for ML-DSA-87). Without `alloc`,
                /// each attempt expands one row at a time.
                ///
                /// # Errors
                ///
                /// Returns [`Error::InvalidLength`] if `context` exceeds 255 bytes,
                /// [`Error::InvalidState`] if signing reaches the attempt limit, or
                /// [`Error::AllocationFailed`] if the matrix cache cannot be allocated
                /// (with `alloc`).
                ///
                /// # Panics
                ///
                /// Panics if the random number generator fails.
                pub fn sign_with_context(
                    &self,
                    message: &[u8],
                    context: &[u8],
                ) -> Result<Signature, Error> {
                    validate_length!(max 255, context.len(), ErrorContext::SignatureContext);
                    let mut random = Zeroizing::new([0u8; 32]);
                    copy_randombytes(&mut random[..]);
                    let mut signature = Signature::new_byte_array();
                    Backend::sign(
                        &self.secret_key,
                        message,
                        context,
                        &random,
                        signature.as_mut_array(),
                    )?;
                    Ok(signature)
                }
            }

            /// Verifies a detached `signature` over `message` for `public_key` with
            /// an empty context.
            ///
            /// # Errors
            ///
            /// Returns [`Error::AuthenticationFailed`] if verification fails.
            pub fn verify(
                message: &[u8],
                signature: &impl ByteArray<{ Backend::SIG_LEN }>,
                public_key: &impl ByteArray<{ Backend::PK_LEN }>,
            ) -> Result<(), Error> {
                verify_with_context(message, signature, public_key, &[])
            }

            /// Verifies a detached `signature` over `message` for `public_key` using
            /// the `context` supplied at signing.
            ///
            /// # Errors
            ///
            /// Returns [`Error::InvalidLength`] if `context` exceeds 255 bytes or
            /// [`Error::AuthenticationFailed`] if verification fails.
            pub fn verify_with_context(
                message: &[u8],
                signature: &impl ByteArray<{ Backend::SIG_LEN }>,
                public_key: &impl ByteArray<{ Backend::PK_LEN }>,
                context: &[u8],
            ) -> Result<(), Error> {
                validate_length!(max 255, context.len(), ErrorContext::SignatureContext);
                if Backend::verify(public_key.as_array(), message, context, signature.as_array()) {
                    Ok(())
                } else {
                    Err(Error::AuthenticationFailed)
                }
            }
        }
    };
}

mldsa_api!(
    /// Detached signatures with Pure ML-DSA-65 (FIPS 204, NIST security
    /// category 3).
    ///
    /// ```
    /// use dryoc::sign::mldsa65::{SigningKeyPair, verify};
    ///
    /// let keypair = SigningKeyPair::generate();
    /// let message = b"Sign this message";
    /// let signature = keypair.sign(message).expect("sign");
    /// verify(message, &signature, keypair.public_key()).expect("valid signature");
    /// ```
    mldsa65,
    MlDsa65,
    6,
    5
);

mldsa_api!(
    /// Detached signatures with Pure ML-DSA-87 (FIPS 204, NIST security
    /// category 5).
    ///
    /// See [`mldsa65`](crate::sign::mldsa65) for an example using the same API.
    mldsa87,
    MlDsa87,
    8,
    7
);
