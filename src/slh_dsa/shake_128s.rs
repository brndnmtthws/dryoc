//! # SLH-DSA-SHAKE-128s
//!
//! FIPS 205 signatures over the message itself (pure `SLH-DSA`, not prehashed
//! `HashSLH-DSA`). [`KeyPair::sign_into`] draws fresh randomness for every
//! signature (hedged signing). [`verify`] also accepts valid signatures
//! produced by deterministic signing.
//!
//! The API works without crate features or heap allocation. The caller
//! supplies a buffer for the 7,856-byte detached signature. Key generation
//! and signing require a working [random number generator](crate::rng).
//!
//! # Example
//!
//! ```
//! use dryoc::slh_dsa::shake_128s::{KeyPair, SIGNATURE_BYTES, verify};
//!
//! let key = KeyPair::generate()?;
//! let mut signature = [0; SIGNATURE_BYTES];
//! key.sign_into(&mut signature, b"release manifest", b"release-v1")?;
//! verify(
//!     &key.public_key(),
//!     b"release manifest",
//!     b"release-v1",
//!     &signature,
//! )?;
//! # Ok::<(), dryoc::Error>(())
//! ```

mod algorithm;

use algorithm::{Message, N, Node, SEED_BYTES, key_root};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::constant_time::ct_eq_bytes;
use crate::error::{Error, ErrorContext};
use crate::rng::try_copy_randombytes;
use crate::types::{ByteArray, MutByteArray, StackByteArray};

/// Length in bytes of the raw public key (`PK.seed || PK.root`).
pub const PUBLIC_KEY_BYTES: usize = 2 * N;
/// Length in bytes of the raw secret key (`SK.seed || SK.prf || PK.seed ||
/// PK.root`).
pub const SECRET_KEY_BYTES: usize = 4 * N;
/// Length in bytes of a detached SLH-DSA-SHAKE-128s signature.
pub const SIGNATURE_BYTES: usize = algorithm::SIGNATURE_BYTES;

/// A fixed-size SLH-DSA-SHAKE-128s public key in FIPS 205 encoding.
pub type PublicKey = StackByteArray<PUBLIC_KEY_BYTES>;

/// An SLH-DSA-SHAKE-128s key pair whose secret key is zeroized on drop.
#[derive(Debug, ZeroizeOnDrop)]
pub struct KeyPair(StackByteArray<SECRET_KEY_BYTES>);

impl KeyPair {
    /// Generates a key pair with fresh randomness.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RandomnessUnavailable`] if the random number generator
    /// fails.
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with(try_copy_randombytes)
    }

    fn generate_with(fill: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> Result<Self, Error> {
        let mut key = StackByteArray::default();
        let (seeds, root) = key.as_mut_array().split_at_mut(SEED_BYTES);
        fill(seeds)?;
        key_root(root.try_into().unwrap(), node(seeds, 0), node(seeds, 2));
        Ok(Self(key))
    }

    /// Imports a raw FIPS 205 secret key.
    ///
    /// The caller remains responsible for wiping the input bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `bytes` is not [`SECRET_KEY_BYTES`]
    /// bytes long, or [`Error::InvalidKey`] if the embedded public root does
    /// not match the root derived from `SK.seed` and `PK.seed`.
    pub fn from_secret_key_bytes(bytes: &[u8]) -> Result<Self, Error> {
        validate_length!(exact SECRET_KEY_BYTES, bytes.len(), ErrorContext::SecretKey);
        let mut root = Zeroizing::new([0; N]);
        key_root(&mut root, node(bytes, 0), node(bytes, 2));
        if !ct_eq_bytes(&root[..], node(bytes, 3)) {
            return Err(Error::invalid_key(ErrorContext::SecretKey));
        }
        Ok(Self(StackByteArray::from(
            <&[u8; SECRET_KEY_BYTES]>::try_from(bytes).unwrap(),
        )))
    }

    /// Returns the public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        let bytes = self.as_secret_key_bytes().last_chunk().unwrap();
        PublicKey::from(bytes)
    }

    /// Borrows the raw secret key in FIPS 205 encoding.
    #[must_use]
    pub fn as_secret_key_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        self.0.as_array()
    }

    /// Writes a detached signature using fresh randomness.
    ///
    /// `context` is an application-specific byte string of at most 255 bytes.
    /// Pass `&[]` for an empty context. The verifier must use the same context.
    /// Any error leaves `signature` untouched.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `context` exceeds 255 bytes or
    /// [`Error::RandomnessUnavailable`] if the random number generator fails.
    pub fn sign_into(
        &self,
        signature: &mut [u8; SIGNATURE_BYTES],
        message: &[u8],
        context: &[u8],
    ) -> Result<(), Error> {
        self.sign_with(signature, message, context, try_copy_randombytes)
    }

    fn sign_with(
        &self,
        signature: &mut [u8; SIGNATURE_BYTES],
        message: &[u8],
        context: &[u8],
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let message = Message::new(message, context)?;
        let mut randomness = Zeroizing::new([0; N]);
        fill(&mut randomness[..])?;
        algorithm::sign(signature, message, self.as_secret_key_bytes(), &randomness);
        Ok(())
    }
}

/// Verifies a detached signature over `message` using the signer's `context`.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if `context` exceeds 255 bytes or
/// `signature` is not [`SIGNATURE_BYTES`] bytes long, or
/// [`Error::AuthenticationFailed`] if the signature does not verify.
pub fn verify(
    public_key: &PublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let message = Message::new(message, context)?;
    let signature = signature.try_into().map_err(
        |_| length_error!(ErrorContext::Signature, signature.len(), exact SIGNATURE_BYTES),
    )?;
    algorithm::verify(signature, message, public_key.as_array())
        .then_some(())
        .ok_or(Error::AuthenticationFailed)
}

fn node(bytes: &[u8], index: usize) -> &Node {
    bytes.as_chunks::<N>().0.get(index).unwrap()
}

#[cfg(test)]
mod tests;
