//! # Public-key authenticated encryption
//!
//! Use [`DryocBox`] to exchange private messages in libsodium's `crypto_box`
//! format. Each party keeps its secret key private and needs a trusted copy
//! of the other party's public key. The recipient can check that a message
//! came from the sender, but can't prove that to anyone else: the recipient
//! can also make a valid box that looks as if the sender made it.
//!
//! Both box formats here rely on X25519 and lack post-quantum protection.
//! If you rely on sender authentication, see [how to preserve it during migration](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration).
//!
//! If you only have the recipient's public key, use a sealed box. Anyone
//! with that public key can make one, so opening it does not identify the
//! sender. Use [`DryocBox::seal`] for libsodium compatibility or
//! [`DryocSealedBox`](crate::dryocsealedbox::DryocSealedBox) if you control
//! both ends and want post-quantum protection.
//!
//! Since 2.2, encrypting and sealing here are [deprecated](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#deprecated-in-22).
//! Decrypting and opening existing boxes are not.
//!
//! ## Encrypt between two parties
//!
//! With [`DryocBox::encrypt`], never reuse a nonce with the same pair of keys,
//! even for messages sent in opposite directions. The box bytes contain only
//! `tag || ciphertext`. Send or store the public nonce alongside them.
//!
//! ```
//! # #[cfg(feature = "alloc")]
//! # {
//! use dryoc::dryocbox::{DryocBox, Nonce, StackKeyPair, VecBox};
//! use dryoc::types::NewByteArray;
//!
//! // Each party generates its own key pair and shares only its public key.
//! let sender_keypair = StackKeyPair::generate();
//! let recipient_keypair = StackKeyPair::generate();
//!
//! let nonce = Nonce::generate(); // A random 24-byte nonce.
//!
//! let message = b"A message to encrypt";
//!
//! let boxed = DryocBox::encrypt_to_vecbox(
//!     message,
//!     &nonce,
//!     &recipient_keypair.public_key,
//!     &sender_keypair.secret_key,
//! )
//! .expect("unable to encrypt");
//!
//! // Send or store the public nonce alongside the box bytes.
//! let packet = (nonce, boxed.to_vec());
//!
//! let (nonce, bytes) = packet;
//! let received = VecBox::from_bytes(&bytes).expect("invalid box");
//!
//! // Decrypt with the recipient's secret key and the sender's public key.
//! let decrypted = received
//!     .decrypt_to_vec(
//!         &nonce,
//!         &sender_keypair.public_key,
//!         &recipient_keypair.secret_key,
//!     )
//!     .expect("unable to decrypt");
//!
//! assert_eq!(message, decrypted.as_slice());
//! # }
//! ```
//!
//! ## Send a libsodium sealed box
//!
//! Obtain a trusted copy of the recipient's public key before sealing.
//! [`DryocBox::seal`] creates a temporary key pair for each message, stores
//! the temporary public key in the box, and handles the nonce for you.
//!
//! ```
//! # #[cfg(feature = "alloc")]
//! # {
//! use dryoc::dryocbox::{DryocBox, StackKeyPair, VecBox};
//!
//! let recipient_keypair = StackKeyPair::generate();
//! let message = b"A message to encrypt";
//!
//! let sealed =
//!     DryocBox::seal_to_vecbox(message, &recipient_keypair.public_key).expect("unable to seal");
//! let bytes = sealed.to_vec();
//! let received = VecBox::from_sealed_bytes(&bytes).expect("invalid sealed box");
//! let decrypted = received
//!     .open_to_vec(&recipient_keypair)
//!     .expect("unable to open");
//!
//! assert_eq!(message, decrypted.as_slice());
//! # }
//! ```
//!
//! ## Format and serialization
//!
//! Both formats use X25519 and XSalsa20-Poly1305.
//!
//! With the `serde` feature,
//! [`serde::Deserialize`](https://docs.rs/serde/latest/serde/trait.Deserialize.html) and
//! [`serde::Serialize`](https://docs.rs/serde/latest/serde/trait.Serialize.html) are implemented
//! for [`DryocBox`].
#![cfg_attr(
    feature = "alloc",
    doc = "With `wincode_0_6`, \
           [`wincode::SchemaRead`](https://docs.rs/wincode/0.6/wincode/trait.SchemaRead.html) and \
           [`wincode::SchemaWrite`](https://docs.rs/wincode/0.6/wincode/trait.SchemaWrite.html) \
           are implemented for [`VecBox`]."
)]
//!
//! ## Additional resources
//!
//! * See the [libsodium documentation](https://doc.libsodium.org/public-key_cryptography/authenticated_encryption)
//!   for more about authenticated public-key encryption
//! * For shared-key encryption, see
//!   [`DryocAeadEnvelope`](crate::dryocaead::DryocAeadEnvelope)
//! * For encrypted message streams, see [`DryocStream`](crate::dryocstream)
#![cfg_attr(
    feature = "protected",
    doc = "* See the [`protected`] module for an example that stores keys in protected memory"
)]

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::constant_time::ct_eq_bytes;
use crate::constants::{
    CRYPTO_BOX_BEFORENMBYTES, CRYPTO_BOX_MACBYTES, CRYPTO_BOX_NONCEBYTES,
    CRYPTO_BOX_PUBLICKEYBYTES, CRYPTO_BOX_SEALBYTES, CRYPTO_BOX_SECRETKEYBYTES,
};
use crate::error::*;
use crate::types::*;
use crate::utils::split_prefix;

/// Stack-allocated public key for authenticated public-key boxes.
pub type PublicKey = StackByteArray<CRYPTO_BOX_PUBLICKEYBYTES>;
/// Stack-allocated secret key for authenticated public-key boxes.
pub type SecretKey = StackByteArray<CRYPTO_BOX_SECRETKEYBYTES>;
/// Stack-allocated nonce for authenticated public-key boxes.
pub type Nonce = StackByteArray<CRYPTO_BOX_NONCEBYTES>;
/// Stack-allocated message authentication code for authenticated public-key
/// boxes.
pub type Mac = StackByteArray<CRYPTO_BOX_MACBYTES>;
/// Stack-allocated public/secret keypair for authenticated public-key
/// boxes.
pub type StackKeyPair = crate::keypair::KeyPair<PublicKey, SecretKey>;

#[cfg(any(
    all(feature = "protected", any(unix, windows)),
    all(doc, not(doctest), feature = "std")
))]
#[cfg_attr(all(feature = "nightly", doc), doc(cfg(feature = "protected")))]
pub mod protected {
    //! # Protected memory type aliases for [`DryocBox`]
    //!
    //! Type aliases for using [`DryocBox`] with protected memory.
    //!
    //! ## Example
    //!
    //! ```
    //! use dryoc::dryocbox::DryocBox;
    //! use dryoc::dryocbox::protected::*;
    //!
    //! // Generate a random sender and recipient keypair, into locked, readonly
    //! // memory.
    //! let sender_keypair = LockedROKeyPair::generate_readonly_locked_keypair().expect("keypair");
    //! let recipient_keypair = LockedROKeyPair::generate_readonly_locked_keypair().expect("keypair");
    //!
    //! // Generate a random nonce, into locked, readonly memory.
    //! let nonce = Nonce::generate_readonly_locked().expect("nonce failed");
    //!
    //! // Read message into locked, readonly memory.
    //! let message = HeapBytes::from_slice_into_readonly_locked(b"Secret message from Santa Claus")
    //!     .expect("message failed");
    //!
    //! // Encrypt message into a locked box.
    //! let dryocbox: LockedBox = DryocBox::encrypt(
    //!     &message,
    //!     &nonce,
    //!     &recipient_keypair.public_key,
    //!     &sender_keypair.secret_key,
    //! )
    //! .expect("encrypt failed");
    //!
    //! // Decrypt message into locked bytes.
    //! let decrypted: LockedBytes = dryocbox
    //!     .decrypt(
    //!         &nonce,
    //!         &sender_keypair.public_key,
    //!         &recipient_keypair.secret_key,
    //!     )
    //!     .expect("decrypt failed");
    //!
    //! assert_eq!(message.as_slice(), decrypted.as_slice());
    //! ```
    use super::*;
    pub use crate::protected::*;

    /// Heap-allocated, page-aligned public key for authenticated public-key
    /// boxes, for use with protected memory.
    pub type PublicKey = HeapByteArray<CRYPTO_BOX_PUBLICKEYBYTES>;
    /// Heap-allocated, page-aligned secret key for authenticated public-key
    /// boxes, for use with protected memory.
    pub type SecretKey = HeapByteArray<CRYPTO_BOX_SECRETKEYBYTES>;
    /// Heap-allocated, page-aligned nonce for authenticated public-key
    /// boxes, for use with protected memory.
    pub type Nonce = HeapByteArray<CRYPTO_BOX_NONCEBYTES>;
    /// Heap-allocated, page-aligned message authentication code for
    /// authenticated public-key boxes, for use with protected memory.
    pub type Mac = HeapByteArray<CRYPTO_BOX_MACBYTES>;

    /// Heap-allocated, page-aligned public/secret keypair for
    /// authenticated public-key boxes, for use with protected memory.
    pub type LockedKeyPair = crate::keypair::KeyPair<Locked<PublicKey>, Locked<SecretKey>>;
    /// Heap-allocated, page-aligned public/secret keypair for
    /// authenticated public-key boxes, for use with protected memory.
    pub type LockedROKeyPair = crate::keypair::KeyPair<LockedRO<PublicKey>, LockedRO<SecretKey>>;
    /// Locked [DryocBox], provided as a type alias for convenience.
    pub type LockedBox = DryocBox<Locked<PublicKey>, Locked<Mac>, LockedBytes>;
}

#[derive(Zeroize, Clone, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
/// A libsodium public-key authenticated encrypted box.
///
/// Refer to [crate::dryocbox] for sample usage.
pub struct DryocBox<
    EphemeralPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
    Mac: ByteArray<CRYPTO_BOX_MACBYTES> + Zeroize,
    Data: Bytes + Zeroize,
> {
    ephemeral_pk: Option<EphemeralPublicKey>,
    tag: Mac,
    data: Data,
}

/// [Vec]-based authenticated public-key box.
#[cfg(feature = "alloc")]
pub type VecBox = DryocBox<PublicKey, Mac, Vec<u8>>;

#[cfg(feature = "wincode_0_6")]
impl_wincode_schema!(VecBox {
    ephemeral_pk: Option<[u8; CRYPTO_BOX_PUBLICKEYBYTES]> = (
        src => &src.ephemeral_pk.as_ref().map(|epk| *epk.as_array()),
        epk => epk.map(Into::into)
    ),
    tag: [u8; CRYPTO_BOX_MACBYTES] = (src => src.tag.as_array(), tag => tag.into()),
    data: Vec<u8> = (src => &src.data, data => data),
});

impl<
    EphemeralPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
    Mac: NewByteArray<CRYPTO_BOX_MACBYTES> + Zeroize,
    Data: NewBytes + ResizableBytes + Zeroize,
> DryocBox<EphemeralPublicKey, Mac, Data>
{
    /// Encrypts a message using `sender_secret_key` for `recipient_public_key`,
    /// and returns a new [`DryocBox`] with ciphertext and tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is too long, `recipient_public_key` is
    /// an unacceptable low-order key, or the output storage does not resize to
    /// the message length.
    #[deprecated(
        since = "2.2.0",
        note = "X25519 has no post-quantum protection; to migrate and still authenticate the sender, see <https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration>"
    )]
    pub fn encrypt<
        Message: Bytes + ?Sized,
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        RecipientPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES>,
        SenderSecretKey: ByteArray<CRYPTO_BOX_SECRETKEYBYTES>,
    >(
        message: &Message,
        nonce: &Nonce,
        recipient_public_key: &RecipientPublicKey,
        sender_secret_key: &SenderSecretKey,
    ) -> Result<Self, Error> {
        use crate::classic::crypto_box::crypto_box_detached;

        let mut dryocbox = Self {
            ephemeral_pk: None,
            tag: Mac::new_byte_array(),
            data: zeroed_bytes(message.as_slice().len()),
        };

        crypto_box_detached(
            dryocbox.data.as_mut_slice(),
            dryocbox.tag.as_mut_array(),
            message.as_slice(),
            nonce.as_array(),
            recipient_public_key.as_array(),
            sender_secret_key.as_array(),
        )?;

        Ok(dryocbox)
    }

    /// Encrypts a message using `precalc_secret_key`, and returns a new
    /// [`DryocBox`] with ciphertext and tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is too long or the output storage does
    /// not resize to the message length.
    #[deprecated(
        since = "2.2.0",
        note = "X25519 has no post-quantum protection; to migrate and still authenticate the sender, see <https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration>"
    )]
    pub fn precalc_encrypt<
        Message: Bytes + ?Sized,
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        PrecalcSecretKey: ByteArray<CRYPTO_BOX_BEFORENMBYTES> + Zeroize,
    >(
        message: &Message,
        nonce: &Nonce,
        precalc_secret_key: &PrecalcSecretKey,
    ) -> Result<Self, Error> {
        use crate::classic::crypto_box::crypto_box_detached_afternm;

        let mut dryocbox = Self {
            ephemeral_pk: None,
            tag: Mac::new_byte_array(),
            data: zeroed_bytes(message.as_slice().len()),
        };

        crypto_box_detached_afternm(
            dryocbox.data.as_mut_slice(),
            dryocbox.tag.as_mut_array(),
            message.as_slice(),
            nonce.as_array(),
            precalc_secret_key.as_array(),
        )?;

        Ok(dryocbox)
    }
}

impl<
    EphemeralPublicKey: NewByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
    Mac: NewByteArray<CRYPTO_BOX_MACBYTES> + Zeroize,
    Data: NewBytes + ResizableBytes + Zeroize,
> DryocBox<EphemeralPublicKey, Mac, Data>
{
    /// Encrypts a message for `recipient_public_key`, using an ephemeral secret
    /// key and nonce. Returns a new [`DryocBox`] with ciphertext, tag, and
    /// ephemeral public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is too long, `recipient_public_key` is
    /// an unacceptable low-order key, or the output storage does not resize to
    /// the message length.
    ///
    /// # Panics
    ///
    /// Panics if the operating system's random number generator fails while
    /// creating the ephemeral keypair.
    #[deprecated(
        since = "2.2.0",
        note = "X25519 has no post-quantum protection; use `DryocSealedBox::seal` with the \
                recipient's X-Wing key"
    )]
    #[allow(deprecated)]
    pub fn seal<
        Message: Bytes + ?Sized,
        RecipientPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES>,
    >(
        message: &Message,
        recipient_public_key: &RecipientPublicKey,
    ) -> Result<Self, Error> {
        use crate::classic::crypto_box::{crypto_box_keypair, crypto_box_seal_nonce};

        let mut nonce = Nonce::new_byte_array();
        let (epk, esk) = crypto_box_keypair();
        let esk = Zeroizing::new(esk);
        crypto_box_seal_nonce(nonce.as_mut_array(), &epk, recipient_public_key.as_array());

        let mut pk = EphemeralPublicKey::new_byte_array();
        pk.copy_from_slice(&epk);

        let mut dryocbox = Self::encrypt(message, &nonce, recipient_public_key, &*esk)?;
        dryocbox.ephemeral_pk = Some(pk);

        Ok(dryocbox)
    }
}

impl<
    'a,
    EphemeralPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + core::convert::TryFrom<&'a [u8]> + Zeroize,
    Mac: ByteArray<CRYPTO_BOX_MACBYTES> + core::convert::TryFrom<&'a [u8]> + Zeroize,
    Data: Bytes + From<&'a [u8]> + Zeroize,
> DryocBox<EphemeralPublicKey, Mac, Data>
{
    /// Initializes a [`DryocBox`] from a slice. Expects the first
    /// [`CRYPTO_BOX_MACBYTES`] bytes to contain the message authentication tag,
    /// with the remaining bytes containing the encrypted message.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` is shorter than one authentication tag or
    /// the tag cannot be converted to `Mac`.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        let (tag, data) = split_prefix(bytes, CRYPTO_BOX_MACBYTES, ErrorContext::Box)?;
        Ok(Self {
            ephemeral_pk: None,
            tag: Mac::try_from(tag)
                .map_err(|_| Error::invalid_encoding(ErrorContext::AuthenticationTag))?,
            data: Data::from(data),
        })
    }

    /// Initializes a sealed [`DryocBox`] from a slice. Expects the first
    /// [`CRYPTO_BOX_PUBLICKEYBYTES`] bytes to contain the ephemeral public key,
    /// the next [`CRYPTO_BOX_MACBYTES`] bytes to be the message authentication
    /// tag, with the remaining bytes containing the encrypted message.
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` is shorter than one ephemeral public key
    /// plus one authentication tag, or if either field cannot be converted to
    /// its target type.
    pub fn from_sealed_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        validate_length!(min CRYPTO_BOX_SEALBYTES, bytes.len(), crate::ErrorContext::SealedBox);

        let (seal, data) = bytes.split_at(CRYPTO_BOX_SEALBYTES);
        let (epk, tag) = seal.split_at(CRYPTO_BOX_PUBLICKEYBYTES);
        Ok(Self {
            ephemeral_pk: Some(
                EphemeralPublicKey::try_from(epk)
                    .map_err(|_| Error::invalid_key(crate::ErrorContext::EphemeralPublicKey))?,
            ),
            tag: Mac::try_from(tag)
                .map_err(|_| Error::invalid_encoding(crate::ErrorContext::AuthenticationTag))?,
            data: Data::from(data),
        })
    }
}

impl<
    EphemeralPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
    Mac: ByteArray<CRYPTO_BOX_MACBYTES> + Zeroize,
    Data: Bytes + Zeroize,
> DryocBox<EphemeralPublicKey, Mac, Data>
{
    /// Returns a new box from the (optional) `ephemeral_pk`, `tag`, and
    /// `data`, consuming each. The order matches the wire format of
    /// [`DryocBox::to_bytes`].
    #[must_use]
    pub fn from_parts(ephemeral_pk: Option<EphemeralPublicKey>, tag: Mac, data: Data) -> Self {
        Self {
            ephemeral_pk,
            tag,
            data,
        }
    }

    /// Returns the ephemeral public key of a sealed box, or [`None`] for a
    /// regular box.
    pub fn ephemeral_pk(&self) -> Option<&EphemeralPublicKey> {
        self.ephemeral_pk.as_ref()
    }

    /// Returns the authentication tag.
    pub fn tag(&self) -> &Mac {
        &self.tag
    }

    /// Returns the ciphertext.
    pub fn data(&self) -> &Data {
        &self.data
    }

    /// Copies `self` into a new [`Vec`]
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// Moves the (optional) ephemeral public key, tag, and data out of this
    /// instance, returning them as a tuple in wire order.
    #[must_use]
    pub fn into_parts(self) -> (Option<EphemeralPublicKey>, Mac, Data) {
        (self.ephemeral_pk, self.tag, self.data)
    }

    /// Decrypts this box using `nonce`, `recipient_secret_key`, and
    /// `sender_public_key`, returning the decrypted message upon success.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext is too long, `sender_public_key` is
    /// an unacceptable low-order key, the output storage has the wrong length,
    /// or authentication fails. Authentication fails for a wrong key, nonce,
    /// tag, or ciphertext.
    ///
    /// # Panics
    ///
    /// Panics if `Output` is locked memory and creating or locking it fails.
    /// Creating the output and sizing it from the ciphertext length happen
    /// before the tag is checked, so this can happen even when authentication
    /// would fail.
    pub fn decrypt<
        Output: ResizableBytes + NewBytes,
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        SenderPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES>,
        RecipientSecretKey: ByteArray<CRYPTO_BOX_SECRETKEYBYTES>,
    >(
        &self,
        nonce: &Nonce,
        sender_public_key: &SenderPublicKey,
        recipient_secret_key: &RecipientSecretKey,
    ) -> Result<Output, Error> {
        use crate::classic::crypto_box::*;

        let mut message: Output = zeroed_bytes(self.data.as_slice().len());

        crypto_box_open_detached(
            message.as_mut_slice(),
            self.data.as_slice(),
            self.tag.as_array(),
            nonce.as_array(),
            sender_public_key.as_array(),
            recipient_secret_key.as_array(),
        )?;

        Ok(message)
    }

    /// Decrypts this box using `nonce` and `precalc_secret_key`, returning the
    /// decrypted message upon success.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext is too long, the output storage has
    /// the wrong length, or authentication fails because the precomputed key,
    /// nonce, tag, or ciphertext does not match.
    ///
    /// # Panics
    ///
    /// Panics if `Output` is locked memory and creating or locking it fails.
    /// Creating the output and sizing it from the ciphertext length happen
    /// before the tag is checked, so this can happen even when authentication
    /// would fail.
    pub fn precalc_decrypt<
        Output: ResizableBytes + NewBytes,
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        PrecalcSecretKey: ByteArray<CRYPTO_BOX_BEFORENMBYTES> + Zeroize,
    >(
        &self,
        nonce: &Nonce,
        precalc_secret_key: &PrecalcSecretKey,
    ) -> Result<Output, Error> {
        use crate::classic::crypto_box::crypto_box_open_detached_afternm;

        let mut message: Output = zeroed_bytes(self.data.as_slice().len());

        crypto_box_open_detached_afternm(
            message.as_mut_slice(),
            self.data.as_slice(),
            self.tag.as_array(),
            nonce.as_array(),
            precalc_secret_key.as_array(),
        )?;

        Ok(message)
    }

    /// Decrypts this sealed box using `recipient_keypair`.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext is too long, the box has no
    /// ephemeral public key, that key is an unacceptable low-order key, the
    /// output storage has the wrong length, or authentication fails.
    /// Authentication fails for the wrong recipient key pair or modified box
    /// data.
    ///
    /// # Panics
    ///
    /// Panics if `Output` is locked memory and creating or locking it fails.
    /// Creating the output and sizing it from the ciphertext length happen
    /// before the tag is checked, so this can happen even when authentication
    /// would fail.
    pub fn open<
        Output: ResizableBytes + NewBytes + Zeroize,
        RecipientPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
        RecipientSecretKey: ByteArray<CRYPTO_BOX_SECRETKEYBYTES> + Zeroize,
    >(
        &self,
        recipient_keypair: &crate::keypair::KeyPair<RecipientPublicKey, RecipientSecretKey>,
    ) -> Result<Output, Error> {
        use crate::classic::crypto_box::*;

        match &self.ephemeral_pk {
            Some(epk) => {
                let mut nonce = Nonce::new_byte_array();
                crypto_box_seal_nonce(
                    nonce.as_mut_array(),
                    epk.as_array(),
                    recipient_keypair.public_key.as_array(),
                );

                self.decrypt(&nonce, epk, &recipient_keypair.secret_key)
            }
            None => Err(Error::missing_data(crate::ErrorContext::EphemeralPublicKey)),
        }
    }

    /// Copies `self` into the target. Can be used with protected memory.
    #[must_use]
    pub fn to_bytes<Bytes: NewBytes + ResizableBytes>(&self) -> Bytes {
        let (tag, data) = (self.tag.as_array(), self.data.as_slice());
        match &self.ephemeral_pk {
            Some(epk) => concat_bytes([epk.as_array(), tag, data]),
            None => concat_bytes([tag, data]),
        }
    }
}

#[cfg(feature = "alloc")]
impl DryocBox<PublicKey, Mac, Vec<u8>> {
    /// Encrypts a message using `sender_secret_key` for `recipient_public_key`,
    /// and returns a new [`DryocBox`] with ciphertext and tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is too long or `recipient_public_key` is
    /// an unacceptable low-order key.
    #[deprecated(
        since = "2.2.0",
        note = "X25519 has no post-quantum protection; to migrate and still authenticate the sender, see <https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration>"
    )]
    #[allow(deprecated)]
    pub fn encrypt_to_vecbox<
        Message: Bytes + ?Sized,
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        RecipientPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES>,
        SenderSecretKey: ByteArray<CRYPTO_BOX_SECRETKEYBYTES>,
    >(
        message: &Message,
        nonce: &Nonce,
        recipient_public_key: &RecipientPublicKey,
        sender_secret_key: &SenderSecretKey,
    ) -> Result<Self, Error> {
        Self::encrypt(message, nonce, recipient_public_key, sender_secret_key)
    }

    /// Encrypts a message using `precalc_secret_key`, and returns a new
    /// [`DryocBox`] with ciphertext and tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is too long or the output storage cannot
    /// hold the ciphertext.
    #[deprecated(
        since = "2.2.0",
        note = "X25519 has no post-quantum protection; to migrate and still authenticate the sender, see <https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration>"
    )]
    #[allow(deprecated)]
    pub fn precalc_encrypt_to_vecbox<
        Message: Bytes + ?Sized,
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        PrecalcSecretKey: ByteArray<CRYPTO_BOX_BEFORENMBYTES> + Zeroize,
    >(
        message: &Message,
        nonce: &Nonce,
        precalc_secret_key: &PrecalcSecretKey,
    ) -> Result<Self, Error> {
        Self::precalc_encrypt(message, nonce, precalc_secret_key)
    }

    /// Encrypts a message for `recipient_public_key`, using an ephemeral secret
    /// key and nonce, and returns a new [`DryocBox`] with the ciphertext,
    /// ephemeral public key, and tag.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is too long or `recipient_public_key` is
    /// an unacceptable low-order key.
    ///
    /// # Panics
    ///
    /// Panics if the operating system's random number generator fails while
    /// creating the ephemeral keypair.
    #[deprecated(
        since = "2.2.0",
        note = "X25519 has no post-quantum protection; use `DryocSealedBox::seal_to_vecbox` with \
                the recipient's X-Wing key"
    )]
    #[allow(deprecated)]
    pub fn seal_to_vecbox<
        Message: Bytes + ?Sized,
        RecipientPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES>,
    >(
        message: &Message,
        recipient_public_key: &RecipientPublicKey,
    ) -> Result<Self, Error> {
        Self::seal(message, recipient_public_key)
    }

    /// Decrypts this box using `nonce`, `recipient_secret_key` and
    /// `sender_public_key`, returning the decrypted message upon success.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext is too long, `sender_public_key` is
    /// an unacceptable low-order key, or authentication fails because a key,
    /// nonce, tag, or ciphertext is wrong.
    pub fn decrypt_to_vec<
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        SenderPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES>,
        RecipientSecretKey: ByteArray<CRYPTO_BOX_SECRETKEYBYTES>,
    >(
        &self,
        nonce: &Nonce,
        sender_public_key: &SenderPublicKey,
        recipient_secret_key: &RecipientSecretKey,
    ) -> Result<Vec<u8>, Error> {
        self.decrypt(nonce, sender_public_key, recipient_secret_key)
    }

    /// Decrypts this box using `nonce` and
    /// `precalc_secret_key`, returning the decrypted message upon
    /// success.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext is too long or authentication fails
    /// because the precomputed key, nonce, tag, or ciphertext does not match.
    pub fn precalc_decrypt_to_vec<
        Nonce: ByteArray<CRYPTO_BOX_NONCEBYTES>,
        PrecalcSecretKey: ByteArray<CRYPTO_BOX_BEFORENMBYTES> + Zeroize,
    >(
        &self,
        nonce: &Nonce,
        precalc_secret_key: &PrecalcSecretKey,
    ) -> Result<Vec<u8>, Error> {
        self.precalc_decrypt(nonce, precalc_secret_key)
    }

    /// Decrypts this sealed box using `recipient_keypair`.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext is too long, the box has no
    /// ephemeral public key, that key is an unacceptable low-order key, or
    /// authentication fails because the recipient key pair or box data is
    /// wrong.
    pub fn open_to_vec<
        RecipientPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
        RecipientSecretKey: ByteArray<CRYPTO_BOX_SECRETKEYBYTES> + Zeroize,
    >(
        &self,
        recipient_keypair: &crate::keypair::KeyPair<RecipientPublicKey, RecipientSecretKey>,
    ) -> Result<Vec<u8>, Error> {
        self.open(recipient_keypair)
    }
}

impl<
    EphemeralPublicKey: ByteArray<CRYPTO_BOX_PUBLICKEYBYTES> + Zeroize,
    Mac: ByteArray<CRYPTO_BOX_MACBYTES> + Zeroize,
    Data: Bytes + Zeroize,
> PartialEq<DryocBox<EphemeralPublicKey, Mac, Data>> for DryocBox<EphemeralPublicKey, Mac, Data>
{
    fn eq(&self, other: &Self) -> bool {
        self.ephemeral_pk.is_some() == other.ephemeral_pk.is_some()
            && ct_eq_bytes(self.tag.as_slice(), other.tag.as_slice())
            && ct_eq_bytes(self.data.as_slice(), other.data.as_slice())
            && match (&self.ephemeral_pk, &other.ephemeral_pk) {
                (Some(ours), Some(theirs)) => ct_eq_bytes(ours.as_slice(), theirs.as_slice()),
                _ => true,
            }
    }
}

#[cfg(all(test, feature = "alloc"))]
#[allow(deprecated)]
mod tests {
    use super::*;
    use crate::constants::CRYPTO_BOX_SEEDBYTES;
    use crate::precalc::PrecalcSecretKey;
    use crate::test_prelude::*;
    use crate::utils::test_util::nacl_box::*;
    use crate::utils::test_util::{hex_array, low_order_public_keys};

    #[test]
    fn open_requires_an_ephemeral_public_key() {
        let box_without_ephemeral_key =
            VecBox::from_bytes(&[0u8; CRYPTO_BOX_MACBYTES]).expect("a regular box should parse");
        let recipient_keypair = StackKeyPair::generate();

        let error = box_without_ephemeral_key
            .open::<Vec<u8>, _, _>(&recipient_keypair)
            .expect_err("a regular box cannot be opened as a sealed box");
        assert!(matches!(
            error,
            Error::MissingData {
                context: crate::ErrorContext::EphemeralPublicKey,
            }
        ));
    }

    struct NaclVector {
        alice: StackKeyPair,
        bob: StackKeyPair,
        nonce: Nonce,
        message: Vec<u8>,
        boxed: Vec<u8>,
    }

    fn nacl_vector() -> NaclVector {
        NaclVector {
            alice: StackKeyPair::from_slices(
                &hex::decode(ALICE_PK).expect("hex"),
                &hex::decode(ALICE_SK).expect("hex"),
            )
            .expect("alice keypair"),
            bob: StackKeyPair::from_slices(
                &hex::decode(BOB_PK).expect("hex"),
                &hex::decode(BOB_SK).expect("hex"),
            )
            .expect("bob keypair"),
            nonce: hex_array(NONCE).into(),
            message: hex::decode(MESSAGE).expect("hex"),
            boxed: hex::decode(BOXED).expect("hex"),
        }
    }

    #[test]
    fn nacl_vector_encrypts_to_known_bytes_and_decrypts_with_swapped_keys() {
        let v = nacl_vector();
        assert_eq!(
            StackKeyPair::from_secret_key(v.alice.secret_key.clone()).public_key,
            v.alice.public_key
        );
        assert_eq!(
            StackKeyPair::from_secret_key(v.bob.secret_key.clone()).public_key,
            v.bob.public_key
        );

        let dryocbox = DryocBox::encrypt_to_vecbox(
            &v.message,
            &v.nonce,
            &v.bob.public_key,
            &v.alice.secret_key,
        )
        .expect("encrypt failed");
        assert_eq!(dryocbox.to_vec(), v.boxed);
        assert_eq!(dryocbox.tag.as_slice(), &v.boxed[..CRYPTO_BOX_MACBYTES]);
        assert_eq!(dryocbox.data, v.boxed[CRYPTO_BOX_MACBYTES..]);
        assert!(dryocbox.ephemeral_pk.is_none());

        let parsed = VecBox::from_bytes(&v.boxed).expect("known-good box should parse");
        assert_eq!(parsed, dryocbox);
        assert_eq!(
            parsed
                .decrypt_to_vec(&v.nonce, &v.alice.public_key, &v.bob.secret_key)
                .expect("decrypt failed"),
            v.message
        );

        // The DH shared key is symmetric, so Bob-to-Alice under the same nonce
        // is the identical box; this is why both directions share one nonce
        // space.
        let reverse = DryocBox::encrypt_to_vecbox(
            &v.message,
            &v.nonce,
            &v.alice.public_key,
            &v.bob.secret_key,
        )
        .expect("encrypt failed");
        assert_eq!(reverse.to_vec(), v.boxed);
    }

    #[test]
    fn nacl_vector_precalculated_key_and_ciphertext_match() {
        let v = nacl_vector();
        let expected_key: StackByteArray<CRYPTO_BOX_BEFORENMBYTES> = hex_array(SHARED_KEY).into();

        let alice_side = PrecalcSecretKey::precalculate(&v.bob.public_key, &v.alice.secret_key)
            .expect("precalculation failed");
        let bob_side = v
            .bob
            .precalculate(&v.alice.public_key)
            .expect("precalculation failed");
        assert_eq!(alice_side.as_array(), expected_key.as_array());
        assert_eq!(alice_side, bob_side);

        let dryocbox = DryocBox::precalc_encrypt_to_vecbox(&v.message, &v.nonce, &alice_side)
            .expect("encrypt failed");
        assert_eq!(dryocbox.to_vec(), v.boxed);

        let parsed = VecBox::from_bytes(&v.boxed).expect("parse");
        assert_eq!(
            parsed
                .precalc_decrypt_to_vec(&v.nonce, &bob_side)
                .expect("decrypt failed"),
            v.message
        );
        // Precalculated and direct decryption interoperate.
        assert_eq!(
            parsed
                .decrypt_to_vec(&v.nonce, &v.alice.public_key, &v.bob.secret_key)
                .expect("decrypt failed"),
            v.message
        );
    }

    #[test]
    fn tampering_and_wrong_keys_are_rejected_and_the_box_stays_usable() {
        let v = nacl_vector();
        let dryocbox = VecBox::from_bytes(&v.boxed).expect("parse");
        let precalc = v.bob.precalculate(&v.alice.public_key).expect("precalc");
        let stranger = StackKeyPair::from_seed(&[9u8; CRYPTO_BOX_SEEDBYTES]);

        // Wrong sender: authentication binds the sender's public key.
        assert!(matches!(
            dryocbox.decrypt_to_vec(&v.nonce, &stranger.public_key, &v.bob.secret_key),
            Err(Error::AuthenticationFailed)
        ));
        // Wrong recipient.
        assert!(matches!(
            dryocbox.decrypt_to_vec(&v.nonce, &v.alice.public_key, &stranger.secret_key),
            Err(Error::AuthenticationFailed)
        ));
        // Low-order sender key is rejected before authentication.
        assert!(
            dryocbox
                .decrypt_to_vec(&v.nonce, &PublicKey::default(), &v.bob.secret_key)
                .is_err()
        );

        let mut wrong_nonce = v.nonce.clone();
        wrong_nonce[0] ^= 1;
        assert!(matches!(
            dryocbox.decrypt_to_vec(&wrong_nonce, &v.alice.public_key, &v.bob.secret_key),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            dryocbox.precalc_decrypt_to_vec(&wrong_nonce, &precalc),
            Err(Error::AuthenticationFailed)
        ));

        for index in [
            0,
            CRYPTO_BOX_MACBYTES - 1,
            CRYPTO_BOX_MACBYTES,
            v.boxed.len() - 1,
        ] {
            let mut tampered = v.boxed.clone();
            tampered[index] ^= 0x80;
            let tampered = VecBox::from_bytes(&tampered).expect("parse");
            assert!(matches!(
                tampered.decrypt_to_vec(&v.nonce, &v.alice.public_key, &v.bob.secret_key),
                Err(Error::AuthenticationFailed)
            ));
            assert!(matches!(
                tampered.precalc_decrypt_to_vec(&v.nonce, &precalc),
                Err(Error::AuthenticationFailed)
            ));
        }

        let mut wrong_precalc = precalc.clone();
        wrong_precalc.as_mut_array()[0] ^= 1;
        assert!(matches!(
            dryocbox.precalc_decrypt_to_vec(&v.nonce, &wrong_precalc),
            Err(Error::AuthenticationFailed)
        ));

        // Rejections leave the box untouched and decryptable.
        assert_eq!(dryocbox.to_vec(), v.boxed);
        assert_eq!(
            dryocbox
                .decrypt_to_vec(&v.nonce, &v.alice.public_key, &v.bob.secret_key)
                .expect("decrypt"),
            v.message
        );
    }

    #[test]
    fn encrypt_rejects_low_order_recipient_key() {
        let v = nacl_vector();
        for low_order in low_order_public_keys() {
            assert!(
                DryocBox::encrypt_to_vecbox(&v.message, &v.nonce, &low_order, &v.alice.secret_key)
                    .is_err()
            );
            assert!(PrecalcSecretKey::precalculate(&low_order, &v.alice.secret_key).is_err());
        }
    }

    #[test]
    fn from_bytes_and_from_sealed_bytes_require_their_prefixes() {
        for len in 0..CRYPTO_BOX_MACBYTES {
            assert!(matches!(
                VecBox::from_bytes(&vec![0u8; len]),
                Err(Error::InvalidLength {
                    context: crate::ErrorContext::Box,
                    actual,
                    ..
                }) if actual == len
            ));
        }
        for len in [0, CRYPTO_BOX_PUBLICKEYBYTES, CRYPTO_BOX_SEALBYTES - 1] {
            assert!(matches!(
                VecBox::from_sealed_bytes(&vec![0u8; len]),
                Err(Error::InvalidLength {
                    context: crate::ErrorContext::SealedBox,
                    actual,
                    ..
                }) if actual == len
            ));
        }

        let empty_sealed =
            VecBox::from_sealed_bytes(&[0x5au8; CRYPTO_BOX_SEALBYTES]).expect("empty sealed box");
        assert!(empty_sealed.data.is_empty());
        assert_eq!(
            empty_sealed.ephemeral_pk.as_ref().map(|epk| epk.as_slice()),
            Some(&[0x5au8; CRYPTO_BOX_PUBLICKEYBYTES][..])
        );
    }

    #[test]
    fn sealed_wire_format_is_ephemeral_key_then_tag_then_ciphertext() {
        let epk: PublicKey = hex_array(ALICE_PK).into();
        let tag: Mac = hex_array(&NONCE[..CRYPTO_BOX_MACBYTES * 2]).into();
        let data = hex::decode(MESSAGE).expect("hex");

        let mut expected = epk.to_vec();
        expected.extend_from_slice(tag.as_slice());
        expected.extend_from_slice(&data);

        let sealed = VecBox::from_parts(Some(epk.clone()), tag.clone(), data.clone());
        assert_eq!(sealed.to_vec(), expected);
        let reparsed = VecBox::from_sealed_bytes(&expected).expect("parse");
        assert_eq!(reparsed, sealed);
        let (parsed_epk, parsed_tag, parsed_data) = reparsed.into_parts();
        assert_eq!(parsed_tag, tag);
        assert_eq!(parsed_data, data);
        assert_eq!(parsed_epk.as_ref(), Some(&epk));

        // Without an ephemeral key the same tag and data serialize as a regular
        // box.
        let regular = VecBox::from_parts(None, tag, data);
        assert_eq!(regular.to_vec(), &expected[CRYPTO_BOX_PUBLICKEYBYTES..]);
    }

    #[test]
    fn sealed_box_authenticates_recipient_and_contents() {
        let v = nacl_vector();
        let sealed = DryocBox::seal_to_vecbox(&v.message, &v.bob.public_key).expect("seal");
        assert_eq!(sealed.open_to_vec(&v.bob).expect("open"), v.message);

        let wrong_recipient = sealed.open_to_vec(&v.alice);
        assert!(matches!(wrong_recipient, Err(Error::AuthenticationFailed)));

        let bytes = sealed.to_vec();
        for index in [
            0,
            CRYPTO_BOX_PUBLICKEYBYTES,
            CRYPTO_BOX_SEALBYTES,
            bytes.len() - 1,
        ] {
            let mut tampered = bytes.clone();
            tampered[index] ^= 0x80;
            let tampered = VecBox::from_sealed_bytes(&tampered).expect("parse");
            assert!(tampered.open_to_vec(&v.bob).is_err());
        }
        assert_eq!(
            VecBox::from_sealed_bytes(&bytes)
                .expect("parse")
                .open_to_vec(&v.bob)
                .expect("open"),
            v.message
        );
    }

    #[test]
    fn precalculated_key_round_trips_through_the_generic_and_vec_apis() {
        let v = nacl_vector();
        let sender = StackKeyPair::generate();
        let recipient = StackKeyPair::generate();
        let nonce = Nonce::generate();
        let key = PrecalcSecretKey::precalculate(&recipient.public_key, &sender.secret_key)
            .expect("precalculation failed");

        for len in [0, 1, 15, 16, 17, 63, 64, 65, v.message.len()] {
            let message = &v.message[..len];

            let generic: VecBox =
                DryocBox::precalc_encrypt(message, &nonce, &key).expect("unable to encrypt");
            let decrypted: Vec<u8> = generic
                .precalc_decrypt(&nonce, &key)
                .expect("unable to decrypt");
            assert_eq!(decrypted, message);

            let vecbox = DryocBox::precalc_encrypt_to_vecbox(message, &nonce, &key)
                .expect("unable to encrypt");
            assert_eq!(vecbox, generic);
            let decrypted = vecbox
                .precalc_decrypt_to_vec(&nonce, &key)
                .expect("unable to decrypt");
            assert_eq!(decrypted, message);
        }
    }

    #[cfg(dryoc_native_tests)]
    mod native_tests {
        use super::*;
        use crate::native_test_util as sodium;

        #[test]
        fn nacl_vector_matches_libsodium_box_and_beforenm() {
            let v = nacl_vector();
            let so_boxed =
                sodium::box_easy(&v.message, &v.nonce, &v.bob.public_key, &v.alice.secret_key);
            assert_eq!(so_boxed, v.boxed);

            let precalc = v.alice.precalculate(&v.bob.public_key).expect("precalc");
            let so_precalc = sodium::box_beforenm(&v.bob.public_key, &v.alice.secret_key)
                .expect("libsodium beforenm");
            assert_eq!(precalc.as_slice(), so_precalc.as_slice());
        }

        #[test]
        fn libsodium_regular_and_precomputed_boxes_decrypt_with_rustaceous() {
            let v = nacl_vector();
            let so_precalc = sodium::box_beforenm(&v.bob.public_key, &v.alice.secret_key)
                .expect("libsodium beforenm");
            let precalc = v.bob.precalculate(&v.alice.public_key).expect("precalc");

            for len in [0, 1, 15, 16, 17, 63, 64, 65, v.message.len()] {
                let plaintext = &v.message[..len];

                let so_boxed =
                    sodium::box_easy(plaintext, &v.nonce, &v.bob.public_key, &v.alice.secret_key);
                let dryocbox = VecBox::from_bytes(&so_boxed).expect("sodium box should parse");
                assert_eq!(
                    dryocbox
                        .decrypt_to_vec(&v.nonce, &v.alice.public_key, &v.bob.secret_key)
                        .expect("decrypt failed"),
                    plaintext
                );
                assert_eq!(
                    dryocbox
                        .precalc_decrypt_to_vec(&v.nonce, &precalc)
                        .expect("precalc decrypt failed"),
                    plaintext
                );

                let so_afternm = sodium::box_easy_afternm(plaintext, &v.nonce, &so_precalc);
                assert_eq!(so_afternm, so_boxed);
                let dryocbox =
                    VecBox::from_bytes(&so_afternm).expect("sodium afternm box should parse");
                assert_eq!(
                    dryocbox
                        .precalc_decrypt_to_vec(&v.nonce, &precalc)
                        .expect("precalc decrypt failed"),
                    plaintext
                );

                let precalc_box =
                    DryocBox::precalc_encrypt_to_vecbox(plaintext, &v.nonce, &precalc)
                        .expect("precalc encrypt failed");
                assert_eq!(
                    sodium::box_open_easy_afternm(&precalc_box.to_vec(), &v.nonce, &so_precalc)
                        .expect("sodium open_precomputed failed"),
                    plaintext
                );
                assert_eq!(
                    sodium::box_open_easy(
                        &precalc_box.to_vec(),
                        &v.nonce,
                        &v.alice.public_key,
                        &v.bob.secret_key
                    )
                    .expect("sodium open failed"),
                    plaintext
                );
            }
        }

        #[test]
        fn libsodium_sealed_box_rejects_wrong_recipient_and_modification() {
            let v = nacl_vector();
            let ciphertext = sodium::box_seal(&v.message, &v.bob.public_key);
            let sealed = VecBox::from_sealed_bytes(&ciphertext).expect("parse");
            assert_eq!(sealed.open_to_vec(&v.bob).expect("open"), v.message);
            assert!(matches!(
                sealed.open_to_vec(&v.alice),
                Err(Error::AuthenticationFailed)
            ));

            for index in [0, CRYPTO_BOX_PUBLICKEYBYTES, CRYPTO_BOX_SEALBYTES] {
                let mut tampered = ciphertext.clone();
                tampered[index] ^= 0x80;
                assert!(
                    VecBox::from_sealed_bytes(&tampered)
                        .expect("parse")
                        .open_to_vec(&v.bob)
                        .is_err()
                );
            }
        }

        #[test]
        fn test_dryocbox_vecbox() {
            for i in 0..20 {
                let message = vec!["hello1"; i].join(" :D ").into_bytes();
                let sender = StackKeyPair::generate();
                let recipient = StackKeyPair::generate();
                let stranger = StackKeyPair::generate();
                let nonce = Nonce::generate();

                let dryocbox = DryocBox::encrypt_to_vecbox(
                    &message,
                    &nonce,
                    &recipient.public_key,
                    &sender.secret_key,
                )
                .expect("encrypt failed");
                let ciphertext = dryocbox.to_vec();
                assert_eq!(
                    ciphertext,
                    sodium::box_easy(&message, &nonce, &recipient.public_key, &sender.secret_key)
                );

                assert_eq!(
                    dryocbox
                        .decrypt_to_vec(&nonce, &sender.public_key, &recipient.secret_key)
                        .expect("decrypt failed"),
                    message
                );
                assert_eq!(
                    sodium::box_open_easy(
                        &ciphertext,
                        &nonce,
                        &sender.public_key,
                        &recipient.secret_key
                    )
                    .expect("libsodium decrypt failed"),
                    message
                );

                dryocbox
                    .decrypt_to_vec(&nonce, &stranger.public_key, &stranger.secret_key)
                    .expect_err("decrypted with another key");
                sodium::box_open_easy(
                    &ciphertext,
                    &nonce,
                    &stranger.public_key,
                    &stranger.secret_key,
                )
                .expect_err("libsodium decrypted with another key");
            }
        }

        #[test]
        fn test_dryocbox_seal_vecbox() {
            for i in 0..20 {
                let keypair_recipient = StackKeyPair::generate();
                let message = vec!["hello1"; i].join(" :D ");
                let dryocbox =
                    DryocBox::seal_to_vecbox(message.as_bytes(), &keypair_recipient.public_key)
                        .unwrap();

                let ciphertext = dryocbox.to_vec();

                let m = dryocbox.open_to_vec(&keypair_recipient).expect("hmm");
                let so_m = sodium::box_seal_open(
                    ciphertext.as_slice(),
                    keypair_recipient.public_key.as_slice(),
                    keypair_recipient.secret_key.as_slice(),
                )
                .unwrap();

                assert_eq!(m, message.as_bytes());
                assert_eq!(m, so_m);
            }
        }

        #[test]
        fn test_dryocbox_open_vecbox() {
            for i in 0..20 {
                let keypair_recipient = StackKeyPair::generate();
                let message = vec!["hello1"; i].join(" :D ");

                let ciphertext =
                    sodium::box_seal(message.as_bytes(), keypair_recipient.public_key.as_slice());

                let dryocbox =
                    DryocBox::from_sealed_bytes(&ciphertext).expect("from sealed bytes failed");

                let m = dryocbox.open_to_vec(&keypair_recipient).expect("hmm");

                assert_eq!(m, message.as_bytes());
            }
        }
    }
}
