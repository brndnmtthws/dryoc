//! # Secret streams
//!
//! Implements libsodium's `crypto_secretstream_xchacha20poly1305_*` functions
//! for encrypting an ordered sequence of messages with a shared secret key.
//! See the [libsodium documentation](https://doc.libsodium.org/secret-key_cryptography/secretstream)
//! for details.
//!
//! # Classic API example
//!
//! ```
//! use dryoc::classic::crypto_secretstream_xchacha20poly1305::*;
//! use dryoc::constants::{
//!     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
//!     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
//!     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
//! };
//! let message1 = b"Arbitrary data to encrypt";
//! let message2 = b"split into";
//! let message3 = b"three messages";
//!
//! // Generate a key
//! let mut key = Key::default();
//! crypto_secretstream_xchacha20poly1305_keygen(&mut key);
//!
//! // Create stream push state
//! let mut state = State::new();
//! let mut header = Header::default();
//! crypto_secretstream_xchacha20poly1305_init_push(&mut state, &mut header, &key);
//!
//! let (mut c1, mut c2, mut c3) = (
//!     vec![0u8; message1.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES],
//!     vec![0u8; message2.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES],
//!     vec![0u8; message3.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES],
//! );
//! // Encrypt a series of messages
//! crypto_secretstream_xchacha20poly1305_push(
//!     &mut state,
//!     &mut c1,
//!     message1,
//!     None,
//!     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
//! )
//! .expect("Encrypt failed");
//! crypto_secretstream_xchacha20poly1305_push(
//!     &mut state,
//!     &mut c2,
//!     message2,
//!     None,
//!     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
//! )
//! .expect("Encrypt failed");
//! crypto_secretstream_xchacha20poly1305_push(
//!     &mut state,
//!     &mut c3,
//!     message3,
//!     None,
//!     CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
//! )
//! .expect("Encrypt failed");
//!
//! // Create stream pull state, using the same key as above with a new state.
//! let mut state = State::new();
//! crypto_secretstream_xchacha20poly1305_init_pull(&mut state, &header, &key);
//!
//! let (mut m1, mut m2, mut m3) = (
//!     vec![0u8; message1.len()],
//!     vec![0u8; message2.len()],
//!     vec![0u8; message3.len()],
//! );
//! let (mut tag1, mut tag2, mut tag3) = (0u8, 0u8, 0u8);
//!
//! // Decrypt the stream of messages
//! crypto_secretstream_xchacha20poly1305_pull(&mut state, &mut m1, &mut tag1, &c1, None)
//!     .expect("Decrypt failed");
//! crypto_secretstream_xchacha20poly1305_pull(&mut state, &mut m2, &mut tag2, &c2, None)
//!     .expect("Decrypt failed");
//! crypto_secretstream_xchacha20poly1305_pull(&mut state, &mut m3, &mut tag3, &c3, None)
//!     .expect("Decrypt failed");
//!
//! assert_eq!(message1, m1.as_slice());
//! assert_eq!(message2, m2.as_slice());
//! assert_eq!(message3, m3.as_slice());
//!
//! assert_eq!(tag1, CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE);
//! assert_eq!(tag2, CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE);
//! assert_eq!(tag3, CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL);
//! ```

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::chacha20::ChaCha20;
use crate::classic::crypto_core::crypto_core_hchacha20;
use crate::constant_time::{ct_eq_bytes, verify_ct};
use crate::constants::{
    CRYPTO_CORE_HCHACHA20_INPUTBYTES, CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX,
    CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_REKEY, CRYPTO_STREAM_CHACHA20_IETF_KEYBYTES,
    CRYPTO_STREAM_CHACHA20_IETF_NONCEBYTES,
};
use crate::error::*;
use crate::poly1305::Poly1305;
use crate::rng::copy_randombytes;
use crate::types::*;
use crate::utils::{WideZeroizing, increment_bytes, pad16, xor_buf, zeroize_bytes};

/// A secret for authenticated secret streams.
pub type Key = [u8; CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES];
/// A nonce for authenticated secret streams.
pub type Nonce = [u8; CRYPTO_STREAM_CHACHA20_IETF_NONCEBYTES];
/// Container for stream header data
pub type Header = [u8; CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES];

/// Stream state data
///
/// Equality compares the key and nonce in constant time.
#[derive(Clone, Default)]
pub struct State {
    k: Key,
    nonce: Nonce,
}

/// Wipes sixteen bytes per store, where a derived impl stores one byte at a
/// time; states are cloned and dropped around every message.
impl Zeroize for State {
    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.k);
        zeroize_bytes(&mut self.nonce);
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for State {}

impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.k, &other.k) & ct_eq_bytes(&self.nonce, &other.nonce)
    }
}

impl Eq for State {}

impl State {
    /// Returns a new stream state with an empty key and nonce.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Generates a random stream key using [crate::rng::copy_randombytes].
pub fn crypto_secretstream_xchacha20poly1305_keygen(key: &mut Key) {
    copy_randombytes(key);
}

fn state_counter(nonce: &mut Nonce) -> &mut [u8] {
    &mut nonce[..CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES]
}

fn state_inonce(nonce: &mut Nonce) -> &mut [u8] {
    &mut nonce[CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES
        ..CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES
            + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES]
}

/// The ciphertext length for a `message_len`-byte message, which must not
/// exceed [`CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX`].
pub(crate) fn ciphertext_len_from_message_len(message_len: usize) -> Result<usize, Error> {
    validate_length!(
        max CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX,
        message_len,
        crate::ErrorContext::Message
    );
    Ok(message_len + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES)
}

/// The message length carried by a `ciphertext_len`-byte ciphertext, which
/// must hold the overhead and at most
/// [`CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX`] message bytes.
pub(crate) fn message_len_from_ciphertext_len(ciphertext_len: usize) -> Result<usize, Error> {
    validate_length!(
        min CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
        ciphertext_len,
        crate::ErrorContext::Ciphertext
    );
    validate_length!(
        max CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX
            + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
        ciphertext_len,
        crate::ErrorContext::Ciphertext
    );
    Ok(ciphertext_len - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES)
}

fn secretstream_length_block(associated_data_len: usize, message_len: usize) -> [u8; 16] {
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(associated_data_len as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(64u64 + message_len as u64).to_le_bytes());
    lengths
}

/// The keystream blocks to produce before the MAC of a message of `mlen`
/// bytes: block 0 keys it, block 1 encrypts the tag, and the message starts at
/// block 2.
#[inline]
fn secretstream_prefix_blocks(mlen: usize) -> usize {
    ChaCha20::prefix_blocks(2 + mlen.div_ceil(64)).max(2)
}

/// Fills the zeroed `prefix` with the first keystream blocks for the current
/// `state`, and returns the cipher after them and the MAC, which has absorbed
/// `associated_data` and its padding. Nothing in `state` is touched.
#[inline]
fn secretstream_start(
    state: &State,
    prefix: &mut [[u8; 64]],
    associated_data: &[u8],
) -> (ChaCha20, Poly1305) {
    let mut cipher = ChaCha20::ietf(&state.k, &state.nonce, 0);
    cipher.write_prefix(prefix);
    let mut mac = Poly1305::new(prefix[0].first_chunk().expect("a block holds the key"));
    mac.update(associated_data);
    mac.update(&[0u8; 16][..pad16(associated_data.len())]);
    (cipher, mac)
}

/// Advances `state` past an authenticated message: XORs `mac` into the
/// implicit nonce, increments the counter, and rekeys when `tag` requests it
/// or the counter wrapped to zero.
#[inline]
fn secretstream_advance(state: &mut State, mac: &[u8], tag: u8) {
    let inonce = state_inonce(&mut state.nonce);
    xor_buf(inonce, mac);

    let counter = state_counter(&mut state.nonce);
    increment_bytes(counter);

    if tag & CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_REKEY
        == CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_REKEY
        || ct_eq_bytes(
            state_counter(&mut state.nonce),
            &[0u8; CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES],
        )
    {
        crypto_secretstream_xchacha20poly1305_rekey(state);
    }
}

fn _crypto_secretstream_xchacha20poly1305_counter_reset(state: &mut State) {
    let counter = state_counter(&mut state.nonce);
    counter.fill(0);
    counter[0] = 1;
}

/// Initializes a push stream for streaming encryption.
///
/// Initializes a push stream into `state` using `key` and returns a stream
/// header. The stream header can be used to initialize a pull stream using the
/// same key (i.e., using [crypto_secretstream_xchacha20poly1305_init_pull]).
///
/// Compatible with libsodium's
/// `crypto_secretstream_xchacha20poly1305_init_push`.
pub fn crypto_secretstream_xchacha20poly1305_init_push(
    state: &mut State,
    header: &mut Header,
    key: &Key,
) {
    copy_randombytes(header);
    secretstream_init(state, header, key);
}

/// Initializes a pull stream for streaming decryption.
///
/// Initializes `state` using `key` and a `header` returned by
/// [`crypto_secretstream_xchacha20poly1305_init_push`].
///
/// Compatible with libsodium's
/// `crypto_secretstream_xchacha20poly1305_init_pull`.
pub fn crypto_secretstream_xchacha20poly1305_init_pull(
    state: &mut State,
    header: &Header,
    key: &Key,
) {
    secretstream_init(state, header, key);
}

fn secretstream_init(state: &mut State, header: &Header, key: &Key) {
    crypto_core_hchacha20(
        &mut state.k,
        header.first_chunk::<16>().expect("16-byte prefix"),
        key,
        None,
    );
    _crypto_secretstream_xchacha20poly1305_counter_reset(state);

    let inonce = state_inonce(&mut state.nonce);
    inonce.copy_from_slice(
        &header[CRYPTO_CORE_HCHACHA20_INPUTBYTES
            ..(CRYPTO_CORE_HCHACHA20_INPUTBYTES
                + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES)],
    );
}

/// Manually rekeys a stream.
///
/// Compatible with libsodium's
/// `crypto_secretstream_xchacha20poly1305_rekey`.
pub fn crypto_secretstream_xchacha20poly1305_rekey(state: &mut State) {
    let mut new_state = WideZeroizing::new(
        [0u8; CRYPTO_STREAM_CHACHA20_IETF_KEYBYTES
            + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES],
    );

    new_state[..CRYPTO_STREAM_CHACHA20_IETF_KEYBYTES].copy_from_slice(&state.k);
    new_state[CRYPTO_STREAM_CHACHA20_IETF_KEYBYTES..]
        .copy_from_slice(state_inonce(&mut state.nonce));

    ChaCha20::ietf(&state.k, &state.nonce, 0).apply_keystream(&mut *new_state);

    state
        .k
        .copy_from_slice(&new_state[0..CRYPTO_STREAM_CHACHA20_IETF_KEYBYTES]);
    state_inonce(&mut state.nonce)
        .copy_from_slice(&new_state[CRYPTO_STREAM_CHACHA20_IETF_KEYBYTES..]);

    _crypto_secretstream_xchacha20poly1305_counter_reset(state);
}

/// [`crypto_secretstream_xchacha20poly1305_push`] without the checks and the
/// state's update, with the first `blocks <= N` keystream blocks produced
/// together.
#[inline(never)]
fn push_message<const N: usize>(
    state: &State,
    blocks: usize,
    ciphertext: &mut [u8],
    message: &[u8],
    associated_data: &[u8],
    tag: u8,
) {
    let mut prefix = WideZeroizing::new([[0u8; 64]; N]);
    let prefix = &mut prefix[..blocks];
    let (mut cipher, mut mac) = secretstream_start(state, prefix, associated_data);
    prefix[1][0] ^= tag;
    mac.update(&prefix[1]);
    ciphertext[0] = prefix[1][0];

    let mlen = message.len();
    let body = &mut ciphertext[1..1 + mlen];
    let (message, rest) = ChaCha20::xor_prefix(prefix[2..].as_flattened(), Some(message), body);
    let done = mlen - rest.len();
    // Whole blocks, unless the message ends in them.
    mac.update(&ciphertext[1..1 + done]);
    if done < mlen {
        cipher.apply_keystream_and_mac(message, &mut ciphertext[1 + done..1 + mlen], &mut mac);
    }
    finish_mac(
        &mut mac,
        associated_data.len(),
        mlen,
        &mut ciphertext[1 + mlen..],
    );
}

/// The message's padding and the two lengths, then the MAC into `output`.
#[inline(always)]
fn finish_mac(mac: &mut Poly1305, ad_len: usize, mlen: usize, output: &mut [u8]) {
    // libsodium pads by mlen mod 16 rather than by the complement to a full
    // block, a bug it keeps for compatibility (see its commit
    // 290197ba3ee72245fdab5e971c8de43a82b19874) and without a safety issue.
    mac.update(&[0; 16][..mlen & 0xf]);
    mac.update(&secretstream_length_block(ad_len, mlen));
    mac.finalize(output);
}

/// Encrypts `message` from the stream for `state`, with `tag` and optional
/// `associated_data`, placing the result into `ciphertext`.
///
/// Compatible with libsodium's `crypto_secretstream_xchacha20poly1305_push`.
///
/// NOTE: The libsodium version of this function contains an alignment bug which
/// was left in place, and is reflected in this implementation for compatibility
/// purposes. Refer to [commit
/// 290197ba3ee72245fdab5e971c8de43a82b19874](https://github.com/jedisct1/libsodium/commit/290197ba3ee72245fdab5e971c8de43a82b19874#diff-dbd9b6026ac3fd057df0ddf00e4d671af16e5df99b4cc7d08b73b61f193d10f5)
///
/// # Errors
///
/// Returns an error if `message` exceeds the maximum supported length or
/// `ciphertext` is not exactly one authentication tag longer than `message`.
pub fn crypto_secretstream_xchacha20poly1305_push(
    state: &mut State,
    ciphertext: &mut [u8],
    message: &[u8],
    associated_data: Option<&[u8]>,
    tag: u8,
) -> Result<(), Error> {
    let expected_ciphertext_len = ciphertext_len_from_message_len(message.len())?;
    validate_length!(
        exact expected_ciphertext_len,
        ciphertext.len(),
        crate::ErrorContext::Ciphertext
    );

    let associated_data = associated_data.unwrap_or(&[]);
    let mlen = message.len();
    let blocks = secretstream_prefix_blocks(mlen);
    if blocks <= 4 {
        push_message::<4>(state, blocks, ciphertext, message, associated_data, tag);
    } else {
        const N: usize = ChaCha20::PREFIX_BLOCKS;
        push_message::<N>(state, blocks, ciphertext, message, associated_data, tag);
    }

    secretstream_advance(state, &ciphertext[1 + mlen..], tag);

    Ok(())
}

/// Decrypts `ciphertext` from the stream for `state` with optional
/// `additional_data`, placing the result into `message` (which must be manually
/// resized) and `tag`. Returns the length of the message.
///
/// Due to a quirk in libsodium's implementation, you need to manually resize
/// `message` to the message length after decrypting when using this function.
///
/// Compatible with libsodium's `crypto_secretstream_xchacha20poly1305_pull`.
///
/// NOTE: The libsodium version of this function contains an alignment bug which
/// was left in place, and is reflected in this implementation for compatibility
/// purposes. Refer to [commit
/// 290197ba3ee72245fdab5e971c8de43a82b19874](https://github.com/jedisct1/libsodium/commit/290197ba3ee72245fdab5e971c8de43a82b19874#diff-dbd9b6026ac3fd057df0ddf00e4d671af16e5df99b4cc7d08b73b61f193d10f5)
///
/// # Errors
///
/// Returns an error if `ciphertext` is too short or too long, `message` lacks
/// space for the plaintext, or authentication fails.
pub fn crypto_secretstream_xchacha20poly1305_pull(
    state: &mut State,
    message: &mut [u8],
    tag: &mut u8,
    ciphertext: &[u8],
    associated_data: Option<&[u8]>,
) -> Result<usize, Error> {
    let mlen = message_len_from_ciphertext_len(ciphertext.len())?;

    validate_length!(min mlen, message.len(), crate::ErrorContext::Message);

    let associated_data = associated_data.unwrap_or(&[]);

    let blocks = secretstream_prefix_blocks(mlen);
    let mut computed = WideZeroizing::new([0u8; 16]);
    let decrypted_tag = if blocks <= 4 {
        pull_message::<4>(
            state,
            blocks,
            message,
            ciphertext,
            associated_data,
            &mut computed,
        )
    } else {
        const N: usize = ChaCha20::PREFIX_BLOCKS;
        pull_message::<N>(
            state,
            blocks,
            message,
            ciphertext,
            associated_data,
            &mut computed,
        )
    }?;
    *tag = decrypted_tag;

    secretstream_advance(state, &*computed, decrypted_tag);

    Ok(mlen)
}

/// [`crypto_secretstream_xchacha20poly1305_pull`] without the length checks and
/// the state's update, with the first `blocks <= N` keystream blocks produced
/// together. Writes the MAC to `computed` and returns the tag byte.
#[inline(never)]
fn pull_message<const N: usize>(
    state: &State,
    blocks: usize,
    message: &mut [u8],
    ciphertext: &[u8],
    associated_data: &[u8],
    computed: &mut [u8; 16],
) -> Result<u8, Error> {
    let mut prefix = WideZeroizing::new([[0u8; 64]; N]);
    let prefix = &mut prefix[..blocks];
    let (mut cipher, mut mac) = secretstream_start(state, prefix, associated_data);
    let decrypted_tag = prefix[1][0] ^ ciphertext[0];
    prefix[1][0] = ciphertext[0];
    mac.update(&prefix[1]);

    let (body, tag) = ciphertext[1..].split_at(ciphertext.len() - 17);
    mac.update(body);
    finish_mac(&mut mac, associated_data.len(), body.len(), computed);
    // The MAC state is key material: wipe it before decrypting.
    drop(mac);

    verify_ct(tag, computed)?;

    let message = &mut message[..body.len()];
    let (body, rest) = ChaCha20::xor_prefix(prefix[2..].as_flattened(), Some(body), message);
    cipher.apply_keystream_b2b(body.expect("there is an input"), rest);
    Ok(decrypted_tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dryocstream::Tag;
    #[cfg(dryoc_native_tests)]
    use crate::test_prelude::*;

    /// The length checks shared by Classic and Rustaceous push and pull
    /// accept exactly `MESSAGEBYTES_MAX` message bytes (libsodium's
    /// `64 * (2^32 - 2)`, capped so the ciphertext length fits a `usize`) and
    /// reject one more, checked on lengths since no test can allocate such a
    /// buffer.
    #[test]
    fn length_checks_accept_exactly_messagebytes_max() {
        const MAX: usize = CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX;
        const ABYTES: usize = CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;

        #[cfg(target_pointer_width = "64")]
        assert_eq!(MAX, 64 * ((1 << 32) - 2));
        #[cfg(not(target_pointer_width = "64"))]
        assert_eq!(MAX, usize::MAX - ABYTES);

        assert!(matches!(ciphertext_len_from_message_len(0), Ok(ABYTES)));
        assert!(matches!(
            ciphertext_len_from_message_len(MAX),
            Ok(len) if len == MAX + ABYTES
        ));
        assert!(matches!(
            ciphertext_len_from_message_len(MAX + 1),
            Err(Error::InvalidLength {
                context: crate::ErrorContext::Message,
                actual,
                constraint: LengthConstraint::AtMost(max),
            }) if actual == MAX + 1 && max == MAX
        ));

        assert!(matches!(
            message_len_from_ciphertext_len(ABYTES - 1),
            Err(Error::InvalidLength {
                context: crate::ErrorContext::Ciphertext,
                actual,
                constraint: LengthConstraint::AtLeast(ABYTES),
            }) if actual == ABYTES - 1
        ));
        assert!(matches!(message_len_from_ciphertext_len(ABYTES), Ok(0)));
        assert!(matches!(
            message_len_from_ciphertext_len(MAX + ABYTES),
            Ok(len) if len == MAX
        ));
        // On 32-bit targets `MAX + ABYTES` is `usize::MAX`, so no longer
        // ciphertext length exists.
        if let Some(too_long) = (MAX + ABYTES).checked_add(1) {
            assert!(matches!(
                message_len_from_ciphertext_len(too_long),
                Err(Error::InvalidLength {
                    context: crate::ErrorContext::Ciphertext,
                    actual,
                    constraint: LengthConstraint::AtMost(max),
                }) if actual == too_long && max == MAX + ABYTES
            ));
        }
    }

    /// Push and pull must reject wrong buffer lengths with the right error
    /// and leave the sentinel output, the tag and the (cloned) state exactly
    /// as they were, and the state must remain usable afterwards. Neither
    /// libsodium nor this implementation validates the tag byte itself.
    #[test]
    fn push_and_pull_reject_invalid_buffer_lengths_without_mutation() {
        let key = Key::default();
        let mut state = State::new();
        let mut header = Header::default();
        crypto_secretstream_xchacha20poly1305_init_push(&mut state, &mut header, &key);
        let original_state = state.clone();
        let message = b"message";

        for len in [
            0,
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES,
            message.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES - 1,
            message.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES + 1,
        ] {
            let mut ciphertext = vec![0xa5u8; len];
            let error = crypto_secretstream_xchacha20poly1305_push(
                &mut state,
                &mut ciphertext,
                message,
                None,
                Tag::Message.bits(),
            )
            .expect_err("ciphertext must be exactly the message plus overhead");
            assert!(
                matches!(
                    error,
                    Error::InvalidLength {
                        context: crate::ErrorContext::Ciphertext,
                        ..
                    }
                ),
                "push into {len} bytes"
            );
            assert_eq!(ciphertext, vec![0xa5u8; len], "push into {len} bytes");
            assert!(state == original_state, "push into {len} bytes");
        }

        let mut ciphertext =
            vec![0u8; message.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
        crypto_secretstream_xchacha20poly1305_push(
            &mut state,
            &mut ciphertext,
            message,
            None,
            Tag::Message.bits(),
        )
        .expect("state must remain usable");

        let mut state = State::new();
        crypto_secretstream_xchacha20poly1305_init_pull(&mut state, &header, &key);
        let original_state = state.clone();
        let mut tag = 0x5a;

        let short_ciphertext = [0u8; CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES - 1];
        let mut output = [0xa5u8; 8];
        let error = crypto_secretstream_xchacha20poly1305_pull(
            &mut state,
            &mut output,
            &mut tag,
            &short_ciphertext,
            None,
        )
        .expect_err("ciphertext must include secretstream overhead");
        assert!(matches!(
            error,
            Error::InvalidLength {
                context: crate::ErrorContext::Ciphertext,
                ..
            }
        ));
        assert_eq!((output, tag), ([0xa5u8; 8], 0x5a));
        assert!(state == original_state);

        let mut output = vec![0xa5u8; message.len() - 1];
        let error = crypto_secretstream_xchacha20poly1305_pull(
            &mut state,
            &mut output,
            &mut tag,
            &ciphertext,
            None,
        )
        .expect_err("the message buffer must hold the plaintext");
        assert!(matches!(
            error,
            Error::InvalidLength {
                context: crate::ErrorContext::Message,
                ..
            }
        ));
        assert_eq!(output, vec![0xa5u8; message.len() - 1]);
        assert_eq!(tag, 0x5a);
        assert!(state == original_state);

        let mut output = vec![0u8; message.len()];
        crypto_secretstream_xchacha20poly1305_pull(
            &mut state,
            &mut output,
            &mut tag,
            &ciphertext,
            None,
        )
        .expect("state must remain usable");
        assert_eq!(
            (output.as_slice(), tag),
            (&message[..], Tag::Message.bits())
        );
    }

    #[test]
    fn pull_authenticates_before_mutating_outputs_or_state() {
        let key = Key::default();
        let mut push_state = State::new();
        let mut header = Header::default();
        crypto_secretstream_xchacha20poly1305_init_push(&mut push_state, &mut header, &key);

        let plaintext = b"do not publish unauthenticated plaintext";
        let mut ciphertext =
            vec![0u8; plaintext.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
        crypto_secretstream_xchacha20poly1305_push(
            &mut push_state,
            &mut ciphertext,
            plaintext,
            Some(b"associated data"),
            Tag::Final.bits(),
        )
        .expect("push failed");

        let mut pull_state = State::new();
        crypto_secretstream_xchacha20poly1305_init_pull(&mut pull_state, &header, &key);
        let original_state = pull_state.clone();
        let mut tampered = ciphertext.clone();
        *tampered.last_mut().expect("authentication tag") ^= 1;
        let mut output = vec![0xa5; plaintext.len()];
        let original_output = output.clone();
        let mut tag = 0x5a;

        assert!(matches!(
            crypto_secretstream_xchacha20poly1305_pull(
                &mut pull_state,
                &mut output,
                &mut tag,
                &tampered,
                Some(b"associated data"),
            ),
            Err(Error::AuthenticationFailed)
        ));
        assert_eq!(output, original_output);
        assert_eq!(tag, 0x5a);
        assert!(pull_state == original_state);

        crypto_secretstream_xchacha20poly1305_pull(
            &mut pull_state,
            &mut output,
            &mut tag,
            &ciphertext,
            Some(b"associated data"),
        )
        .expect("state must remain usable after authentication failure");
        assert_eq!(output, plaintext);
        assert_eq!(tag, Tag::Final.bits());
    }

    #[test]
    fn length_block_uses_fixed_width_little_endian_values() {
        let lengths = secretstream_length_block(0x0102_0304, 0x0506_0708);

        assert_eq!(&lengths[..8], &0x0102_0304u64.to_le_bytes());
        assert_eq!(&lengths[8..], &(64u64 + 0x0506_0708).to_le_bytes());
    }

    #[test]
    fn test_sizes() {
        use crate::constants::*;

        const _: () = assert!(
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES
                == CRYPTO_CORE_HCHACHA20_INPUTBYTES
                    + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES
        );

        const _: () = assert!(
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES
                == CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES
        );

        const _: () = assert!(
            CRYPTO_STREAM_CHACHA20_IETF_NONCEBYTES
                == CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES
                    + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES
        );

        const _: () = assert!(
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX
                <= CRYPTO_AEAD_CHACHA20POLY1305_IETF_MESSAGEBYTES_MAX
        );

        const _: () = assert!(
            CRYPTO_ONETIMEAUTH_POLY1305_BYTES >= CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_INONCEBYTES
        );

        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(
                CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_MESSAGEBYTES_MAX,
                usize::MAX - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES
            );
            assert_eq!(
                CRYPTO_AEAD_CHACHA20POLY1305_IETF_MESSAGEBYTES_MAX,
                usize::MAX - CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES
            );
            assert_eq!(
                CRYPTO_SECRETBOX_MESSAGEBYTES_MAX,
                usize::MAX - CRYPTO_SECRETBOX_MACBYTES
            );
        }
    }

    /// Associated data shorter than a Poly1305 block and longer than several
    /// authenticates the message, and a change to it is rejected. The message
    /// buffer may be longer than the message, whose length pull returns.
    #[test]
    fn test_secretstream_aad() {
        let mut key = Key::default();
        crypto_secretstream_xchacha20poly1305_keygen(&mut key);
        let message = b"hello world";

        let large_aad = [0x42u8; 328];
        let mut wrong_large_aad = large_aad;
        wrong_large_aad[100] = 0x43;
        for (aad, wrong_aad) in [
            (&large_aad[..], &wrong_large_aad[..]),
            (&b"abc"[..], &b"xyz"[..]),
        ] {
            let mut push_state = State::new();
            let mut header = Header::default();
            crypto_secretstream_xchacha20poly1305_init_push(&mut push_state, &mut header, &key);
            let mut pull_state = State::new();
            crypto_secretstream_xchacha20poly1305_init_pull(&mut pull_state, &header, &key);

            let mut ciphertext =
                vec![0u8; message.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
            crypto_secretstream_xchacha20poly1305_push(
                &mut push_state,
                &mut ciphertext,
                message,
                Some(aad),
                Tag::Message.bits(),
            )
            .expect("push failed");

            let mut output = vec![0xa5u8; ciphertext.len()];
            let mut tag = 0x5a;
            assert!(matches!(
                crypto_secretstream_xchacha20poly1305_pull(
                    &mut pull_state,
                    &mut output,
                    &mut tag,
                    &ciphertext,
                    Some(wrong_aad),
                ),
                Err(Error::AuthenticationFailed)
            ));

            let mlen = crypto_secretstream_xchacha20poly1305_pull(
                &mut pull_state,
                &mut output,
                &mut tag,
                &ciphertext,
                Some(aad),
            )
            .expect("pull failed");
            assert_eq!((&output[..mlen], tag), (&message[..], Tag::Message.bits()));
            assert!(output[mlen..].iter().all(|&byte| byte == 0xa5));
        }
    }

    #[cfg(dryoc_native_tests)]
    mod native_tests {
        use libsodium_sys::crypto_secretstream_xchacha20poly1305_state as SoState;

        use super::*;
        use crate::constants::{
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
            CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_PUSH,
        };

        /// libsodium's state mirroring `state`.
        fn so_state(state: &State) -> SoState {
            SoState {
                k: state.k,
                nonce: state.nonce,
                _pad: [0u8; 8],
            }
        }

        fn assert_same_state(so: &SoState, state: &State, ctx: &str) {
            assert_eq!((so.k, so.nonce), (state.k, state.nonce), "{ctx}: state");
        }

        /// libsodium's push, returning the ciphertext.
        fn so_push(so: &mut SoState, message: &[u8], ad: &[u8], tag: u8) -> Vec<u8> {
            crate::native_test_util::init();
            let mut ciphertext =
                vec![0u8; message.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
            let mut clen: libc::c_ulonglong = 0;
            // SAFETY: every pointer comes from a live buffer of the length
            // passed beside it; `ciphertext` has room for the message and
            // the overhead.
            let rc = unsafe {
                libsodium_sys::crypto_secretstream_xchacha20poly1305_push(
                    so,
                    ciphertext.as_mut_ptr(),
                    &mut clen,
                    message.as_ptr(),
                    message.len() as libc::c_ulonglong,
                    ad.as_ptr(),
                    ad.len() as libc::c_ulonglong,
                    tag,
                )
            };
            assert_eq!((rc, clen as usize), (0, ciphertext.len()));
            ciphertext
        }

        /// libsodium's pull, returning the message and tag.
        fn so_pull(so: &mut SoState, ciphertext: &[u8], ad: &[u8]) -> (Vec<u8>, u8) {
            crate::native_test_util::init();
            let mut message =
                vec![0u8; ciphertext.len() - CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
            let mut mlen: libc::c_ulonglong = 0;
            let mut tag: libc::c_uchar = 0;
            // SAFETY: as in `so_push`; `message` has room for the plaintext.
            let rc = unsafe {
                libsodium_sys::crypto_secretstream_xchacha20poly1305_pull(
                    so,
                    message.as_mut_ptr(),
                    &mut mlen,
                    &mut tag,
                    ciphertext.as_ptr(),
                    ciphertext.len() as libc::c_ulonglong,
                    ad.as_ptr(),
                    ad.len() as libc::c_ulonglong,
                )
            };
            assert_eq!((rc, mlen as usize), (0, message.len()));
            (message, tag)
        }

        /// Pushes `message` with both implementations from equal states and
        /// checks the ciphertexts and the advanced states agree, then pulls
        /// it with both from equal pull states and checks the message, tag
        /// and advanced states agree.
        #[allow(clippy::too_many_arguments)]
        fn check_push_pull_match_libsodium(
            push_state: &mut State,
            so_push_state: &mut SoState,
            pull_state: &mut State,
            so_pull_state: &mut SoState,
            message: &[u8],
            ad: &[u8],
            tag: u8,
            ctx: &str,
        ) {
            let expected = so_push(so_push_state, message, ad, tag);
            let mut ciphertext =
                vec![0xa5u8; message.len() + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
            crypto_secretstream_xchacha20poly1305_push(
                push_state,
                &mut ciphertext,
                message,
                Some(ad),
                tag,
            )
            .expect("push");
            assert_eq!(ciphertext, expected, "{ctx}: ciphertext");
            assert_same_state(so_push_state, push_state, &format!("{ctx}: push"));

            let (expected_message, expected_tag) = so_pull(so_pull_state, &ciphertext, ad);
            let mut output = vec![0u8; message.len()];
            let mut pulled_tag = 0xa5;
            let mlen = crypto_secretstream_xchacha20poly1305_pull(
                pull_state,
                &mut output,
                &mut pulled_tag,
                &ciphertext,
                Some(ad),
            )
            .expect("pull");
            assert_eq!(mlen, message.len(), "{ctx}: pulled length");
            assert_eq!(
                (&output, pulled_tag),
                (&expected_message, expected_tag),
                "{ctx}: pull"
            );
            assert_eq!(
                (&output, pulled_tag),
                (&message.to_vec(), tag),
                "{ctx}: round trip"
            );
            assert_same_state(so_pull_state, pull_state, &format!("{ctx}: pull"));
        }

        /// Message lengths around the ChaCha20 block (the message starts at
        /// block 2, after the MAC key and tag blocks) and around the vector
        /// kernels' 8-, 9- and 16-block chunks.
        fn boundary_lens() -> Vec<usize> {
            let mut lens = vec![0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129];
            for chunk in [8 * 64, 9 * 64, 16 * 64] {
                lens.extend([
                    chunk - 129,
                    chunk - 128,
                    chunk - 127,
                    chunk - 1,
                    chunk,
                    chunk + 1,
                ]);
            }
            lens.sort_unstable();
            lens.dedup();
            lens
        }

        /// One stream carrying every tag (MESSAGE, PUSH, REKEY, FINAL, and an
        /// arbitrary byte, which both implementations pass through and rekey
        /// on because its REKEY bit is set) over every message length in
        /// [`boundary_lens`] with empty, partial-block and whole-block
        /// associated data, against libsodium at every step.
        #[test]
        fn test_every_tag_and_length_matches_libsodium() {
            let mut rng = crate::utils::test_util::XorShift64::new(0x7f4a_7c15_9e37_79b9);
            let key: Key = rng.next_bytes32();
            let mut push_state = State::new();
            let header: Header = core::array::from_fn(|i| i as u8);
            crypto_secretstream_xchacha20poly1305_init_pull(&mut push_state, &header, &key);
            let mut pull_state = push_state.clone();
            let mut so_push_state = so_state(&push_state);
            let mut so_pull_state = so_state(&pull_state);

            let tags = [
                CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
                CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_PUSH,
                CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_REKEY,
                CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL,
                0x42,
            ];
            let ads: [&[u8]; 5] = [b"", b"aad", &[0x5a; 15], &[0x5a; 16], &[0x5a; 17]];
            for len in boundary_lens() {
                let message: Vec<u8> = (0..len.div_ceil(8))
                    .flat_map(|_| rng.next_u64().to_le_bytes())
                    .take(len)
                    .collect();
                for tag in tags {
                    for ad in ads {
                        check_push_pull_match_libsodium(
                            &mut push_state,
                            &mut so_push_state,
                            &mut pull_state,
                            &mut so_pull_state,
                            &message,
                            ad,
                            tag,
                            &format!("len {len}, tag {tag:#04x}, ad {}", ad.len()),
                        );
                    }
                }
            }
        }

        /// With the counter set to its last values, the pushes that carry it
        /// through `ff ff ff ff` to zero must rekey automatically exactly as
        /// libsodium does (a MESSAGE tag, so only the wrap triggers it), and
        /// the stream must continue in step afterwards, on both sides.
        #[test]
        fn test_counter_wrap_rekeys_like_libsodium() {
            let mut rng = crate::utils::test_util::XorShift64::new(0x2545_f491_4f6c_dd1d);
            let key: Key = rng.next_bytes32();
            for start in [
                [0xfd, 0xff, 0xff, 0xff],
                [0xfe, 0xff, 0xff, 0xff],
                [0xff; 4],
            ] {
                let mut push_state = State::new();
                let mut header = Header::default();
                crypto_secretstream_xchacha20poly1305_init_push(&mut push_state, &mut header, &key);
                let mut pull_state = State::new();
                crypto_secretstream_xchacha20poly1305_init_pull(&mut pull_state, &header, &key);
                push_state.nonce[..CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES]
                    .copy_from_slice(&start);
                pull_state.nonce[..CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES]
                    .copy_from_slice(&start);
                let mut so_push_state = so_state(&push_state);
                let mut so_pull_state = so_state(&pull_state);

                let before_wrap = push_state.clone();
                for step in 0..5 {
                    let message: Vec<u8> = (0..37 * step).map(|i| i as u8).collect();
                    check_push_pull_match_libsodium(
                        &mut push_state,
                        &mut so_push_state,
                        &mut pull_state,
                        &mut so_pull_state,
                        &message,
                        b"counter",
                        CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
                        &format!("start {start:02x?}, step {step}"),
                    );
                    let counter = u32::from_le_bytes(
                        push_state.nonce[..CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_COUNTERBYTES]
                            .try_into()
                            .unwrap(),
                    );
                    let wrapped = u32::from_le_bytes(start).checked_add(step + 1).is_none();
                    if wrapped {
                        // Rekeyed: fresh key, counter reset to 1.
                        assert_ne!(
                            push_state.k, before_wrap.k,
                            "start {start:02x?}, step {step}"
                        );
                        assert_eq!(
                            counter,
                            (step + 1) - (u32::MAX - u32::from_le_bytes(start)),
                            "start {start:02x?}, step {step}"
                        );
                    } else {
                        assert_eq!(
                            push_state.k, before_wrap.k,
                            "start {start:02x?}, step {step}"
                        );
                        assert_eq!(
                            counter,
                            u32::from_le_bytes(start) + step + 1,
                            "start {start:02x?}, step {step}"
                        );
                    }
                }
            }
        }

        /// libsodium's `init_push`: its state and the header it drew.
        fn so_init_push(key: &Key) -> (SoState, Header) {
            crate::native_test_util::init();
            let mut so = so_state(&State::new());
            let mut header = Header::default();
            // SAFETY: `so` is a live state, and `header` and `key` are arrays
            // of libsodium's sizes.
            let rc = unsafe {
                libsodium_sys::crypto_secretstream_xchacha20poly1305_init_push(
                    &mut so,
                    header.as_mut_ptr(),
                    key.as_ptr(),
                )
            };
            assert_eq!(rc, 0);
            (so, header)
        }

        /// libsodium's `init_pull`.
        fn so_init_pull(header: &Header, key: &Key) -> SoState {
            crate::native_test_util::init();
            let mut so = so_state(&State::new());
            // SAFETY: as in `so_init_push`.
            let rc = unsafe {
                libsodium_sys::crypto_secretstream_xchacha20poly1305_init_pull(
                    &mut so,
                    header.as_ptr(),
                    key.as_ptr(),
                )
            };
            assert_eq!(rc, 0);
            so
        }

        /// Either implementation's header initializes both to the same state,
        /// and the streams stay in step over many messages, every seventh of
        /// which rekeys.
        #[test]
        fn test_init_and_long_streams_match_libsodium() {
            let mut key = Key::default();
            crypto_secretstream_xchacha20poly1305_keygen(&mut key);
            for sodium_header in [false, true] {
                let mut push_state = State::new();
                let (mut so_push_state, header) = if sodium_header {
                    let (so, header) = so_init_push(&key);
                    crypto_secretstream_xchacha20poly1305_init_pull(&mut push_state, &header, &key);
                    (so, header)
                } else {
                    let mut header = Header::default();
                    crypto_secretstream_xchacha20poly1305_init_push(
                        &mut push_state,
                        &mut header,
                        &key,
                    );
                    (so_init_pull(&header, &key), header)
                };
                let mut pull_state = State::new();
                crypto_secretstream_xchacha20poly1305_init_pull(&mut pull_state, &header, &key);
                let mut so_pull_state = so_init_pull(&header, &key);
                let ctx = format!("libsodium header {sodium_header}");
                assert_same_state(&so_push_state, &push_state, &ctx);
                assert_same_state(&so_pull_state, &pull_state, &ctx);

                for i in 0..100 {
                    let tag = if i % 7 == 0 { Tag::Rekey } else { Tag::Message };
                    check_push_pull_match_libsodium(
                        &mut push_state,
                        &mut so_push_state,
                        &mut pull_state,
                        &mut so_pull_state,
                        format!("hello {i}").as_bytes(),
                        format!("aad {i}").as_bytes(),
                        tag.bits(),
                        &format!("{ctx}, message {i}"),
                    );
                }
            }
        }

        #[test]
        fn test_rekey() {
            crate::native_test_util::init();

            let mut key = Key::default();
            crypto_secretstream_xchacha20poly1305_keygen(&mut key);
            let mut state = State::new();
            crypto_secretstream_xchacha20poly1305_init_push(
                &mut state,
                &mut Header::default(),
                &key,
            );
            let mut so = so_state(&state);

            crypto_secretstream_xchacha20poly1305_rekey(&mut state);
            // SAFETY: `so` is an initialized state.
            unsafe { libsodium_sys::crypto_secretstream_xchacha20poly1305_rekey(&mut so) };
            assert_same_state(&so, &state, "rekey");
        }

        #[cfg(feature = "nightly")]
        mod benches {
            extern crate test;

            use core::hint::black_box;

            use super::*;

            fn bench_push<const SODIUM: bool>(b: &mut test::Bencher, len: usize) {
                crate::native_test_util::init();
                let mut state = State::default();
                // Both directions derive the same state from a header. A fixed
                // test header gives both benchmarks the same stream, without
                // RNG.
                crypto_secretstream_xchacha20poly1305_init_pull(&mut state, &[7; 24], &[9; 32]);
                let mut so = so_state(&state);
                let message = vec![0x42; len];
                let mut ciphertext = vec![0; len + CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES];
                let tag = CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;

                // Check the first record and start timing from equal, advanced
                // states.
                let expected = so_push(&mut so, &message, &[], tag);
                crypto_secretstream_xchacha20poly1305_push(
                    &mut state,
                    &mut ciphertext,
                    &message,
                    None,
                    tag,
                )
                .unwrap();
                assert_eq!(ciphertext, expected);
                assert_same_state(&so, &state, "benchmark setup");

                b.bytes = len as u64;
                b.iter(|| {
                    let input = black_box(message.as_slice());
                    if SODIUM {
                        // SAFETY: the stream is initialized, the output has
                        // room for the input plus ABYTES, and both optional
                        // pointers may be null.
                        let rc = unsafe {
                            libsodium_sys::crypto_secretstream_xchacha20poly1305_push(
                                &mut so,
                                ciphertext.as_mut_ptr(),
                                core::ptr::null_mut(),
                                input.as_ptr(),
                                input.len() as u64,
                                core::ptr::null(),
                                0,
                                tag,
                            )
                        };
                        assert_eq!(rc, 0);
                    } else {
                        crypto_secretstream_xchacha20poly1305_push(
                            &mut state,
                            &mut ciphertext,
                            input,
                            None,
                            tag,
                        )
                        .unwrap();
                    }
                    black_box(ciphertext.as_slice());
                });
            }

            #[bench]
            fn secretstream_push_64b_bench(b: &mut test::Bencher) {
                bench_push::<false>(b, 64);
            }

            #[bench]
            fn libsodium_secretstream_push_64b_bench(b: &mut test::Bencher) {
                bench_push::<true>(b, 64);
            }

            #[bench]
            fn secretstream_push_16kib_bench(b: &mut test::Bencher) {
                bench_push::<false>(b, 16 * 1024);
            }

            #[bench]
            fn libsodium_secretstream_push_16kib_bench(b: &mut test::Bencher) {
                bench_push::<true>(b, 16 * 1024);
            }
        }
    }
}
