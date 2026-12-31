use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::Error;
use crate::utils::{load_u64_le, zeroize_bytes, zeroize_u64s};

#[cfg(all(feature = "simd_backend", feature = "nightly"))]
mod blake2b_simd;
#[cfg(all(feature = "simd_backend", feature = "nightly"))]
use blake2b_simd::compress;

// The soft backend (with its AArch64 rounds) is still compiled for tests of
// the portable-SIMD build so the two are checked against each other.
#[cfg(any(test, not(all(feature = "simd_backend", feature = "nightly"))))]
mod blake2b_soft;
#[cfg(not(all(feature = "simd_backend", feature = "nightly")))]
use blake2b_soft::compress;

#[cfg(all(
    any(test, not(all(feature = "simd_backend", feature = "nightly"))),
    target_arch = "aarch64",
    target_endian = "little",
    not(miri)
))]
pub(crate) mod blake2b_aarch64;

// The x86-64 kernels are only reached through the soft backend's `compress`.
#[cfg(all(
    target_arch = "x86_64",
    any(test, not(all(feature = "simd_backend", feature = "nightly"))),
    not(miri)
))]
pub(crate) mod blake2b_x86_64;

pub(crate) const BLOCKBYTES: usize = 128;
pub(crate) const OUTBYTES: usize = 64;
#[cfg(feature = "alloc")]
pub(crate) const HALFOUTBYTES: usize = OUTBYTES / 2;
pub(crate) const KEYBYTES: usize = 64;
pub(crate) const SALTBYTES: usize = 16;
pub(crate) const PERSONALBYTES: usize = 16;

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

/// Adds `inc` bytes to the 128-bit block counter.
#[inline]
fn increment_counter(t: &mut [u64; 2], inc: usize) {
    let (lo, carry) = t[0].overflowing_add(inc as u64);
    t[0] = lo;
    t[1] = t[1].wrapping_add(carry as u64);
}

/// A BLAKE2b computation in progress.
#[derive(Clone, Debug)]
pub(crate) struct State {
    h: [u64; 8],
    t: [u64; 2],
    f: [u64; 2],
    buf: [u8; BLOCKBYTES],
    buflen: usize,
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        self.h.zeroize();
        self.t.zeroize();
        self.f.zeroize();
        zeroize_bytes(&mut self.buf);
        self.buflen.zeroize();
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for State {}

impl Default for State {
    fn default() -> Self {
        Self {
            h: [0u64; 8],
            t: [0u64; 2],
            f: [0u64; 2],
            buf: [0u8; BLOCKBYTES],
            buflen: 0,
        }
    }
}

impl State {
    pub(crate) fn init(
        outlen: u8,
        key: Option<&[u8]>,
        salt: Option<&[u8; SALTBYTES]>,
        personal: Option<&[u8; PERSONALBYTES]>,
    ) -> Result<State, Error> {
        validate_length!(
            1,
            OUTBYTES,
            outlen as usize,
            crate::ErrorContext::Blake2bOutput
        );
        let key_len = key.map_or(0, <[u8]>::len);
        validate_length!(max KEYBYTES, key_len, crate::ErrorContext::Blake2bKey);

        let mut state = Self {
            h: param_iv(outlen as usize, key_len, salt, personal),
            t: [0; 2],
            f: [0; 2],
            buf: [0; BLOCKBYTES],
            buflen: 0,
        };
        if let Some(key) = key {
            // The zero-padded key block, buffered as `update` would buffer a
            // first full block (kept for `finalize` in case it is the last).
            state.buf[..key.len()].copy_from_slice(key);
            state.buflen = BLOCKBYTES;
        }

        // `state` holds the key block in memory (the copy above goes through
        // `memcpy`): move it out and let the local drop (wipe).
        Ok(core::mem::take(&mut state))
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        if input.is_empty() {
            return;
        }

        // Fill a partially-filled buffer first. The buffer is only compressed
        // once more input follows it, so a message that ends exactly on a
        // block boundary keeps its final block for `finalize`.
        if self.buflen > 0 {
            let take = BLOCKBYTES - self.buflen;
            if input.len() <= take {
                self.buf[self.buflen..self.buflen + input.len()].copy_from_slice(input);
                self.buflen += input.len();
                return;
            }
            self.buf[self.buflen..].copy_from_slice(&input[..take]);
            input = &input[take..];
            increment_counter(&mut self.t, BLOCKBYTES);
            compress(&mut self.h, &self.t, &self.f, &self.buf);
            // The buffer outlives this call and `Clone` copies it, so
            // processed input, or the key, must not stay in it.
            zeroize_bytes(&mut self.buf);
            self.buflen = 0;
        }

        // Compress every full block except the last one, which may be final.
        while input.len() > BLOCKBYTES {
            let (block, rest) = input.split_first_chunk::<BLOCKBYTES>().unwrap();
            increment_counter(&mut self.t, BLOCKBYTES);
            compress(&mut self.h, &self.t, &self.f, block);
            input = rest;
        }

        self.buf[..input.len()].copy_from_slice(input);
        self.buflen = input.len();
    }

    pub(crate) fn finalize(mut self, output: &mut [u8]) -> Result<(), Error> {
        self.finalize_in_place(output)
        // `self` is dropped here, which wipes the whole state.
    }

    /// [`State::finalize`] without consuming `self`, for callers that keep
    /// the state where it is (moving it out leaves unwiped copies) and let it
    /// drop there.
    pub(crate) fn finalize_in_place(&mut self, output: &mut [u8]) -> Result<(), Error> {
        validate_length!(
            1,
            OUTBYTES,
            output.len(),
            crate::ErrorContext::Blake2bOutput
        );

        if self.f[0] != 0 {
            return Err(Error::invalid_state(crate::ErrorContext::Blake2b));
        }

        increment_counter(&mut self.t, self.buflen);
        self.f[0] = u64::MAX;
        self.buf[self.buflen..].fill(0);
        compress(&mut self.h, &self.t, &self.f, &self.buf);

        write_digest(output, &self.h);

        Ok(())
    }

    /// Presets the byte counter so a short message drives its low word
    /// across `u64::MAX` (see
    /// `native_tests::test_counter_carry_matches_libsodium`).
    #[cfg(all(test, dryoc_native_tests))]
    fn set_counter(&mut self, t: [u64; 2]) {
        self.t = t;
    }
}

/// Writes the first `output.len()` bytes of the digest, at most `OUTBYTES`.
fn write_digest(output: &mut [u8], h: &[u64; 8]) {
    // Stored word by word: `copy_from_slice` of each word's bytes stayed out of
    // line at opt-level `z` and `s`, taking every chaining word (those past a
    // short output are never released) through a stack temporary.
    let mut buffer = [0u8; OUTBYTES];
    let ([b0, b1, b2, b3, b4, b5, b6, b7], []) = buffer.as_chunks_mut::<8>() else {
        unreachable!("the digest is eight words")
    };
    *b0 = h[0].to_le_bytes();
    *b1 = h[1].to_le_bytes();
    *b2 = h[2].to_le_bytes();
    *b3 = h[3].to_le_bytes();
    *b4 = h[4].to_le_bytes();
    *b5 = h[5].to_le_bytes();
    *b6 = h[6].to_le_bytes();
    *b7 = h[7].to_le_bytes();
    output.copy_from_slice(&buffer[..output.len()]);
    zeroize_bytes(&mut buffer);
}

/// Hashes a whole message, without building, buffering through and wiping a
/// `State`: full blocks are compressed where they are.
///
/// `h` is the parameter-block-adjusted IV, `key` holds at most `KEYBYTES` and
/// `output` `1..=OUTBYTES`.
fn hash_whole(output: &mut [u8], mut h: [u64; 8], key: Option<&[u8]>, mut input: &[u8]) {
    debug_assert!(!output.is_empty() && output.len() <= OUTBYTES);
    let mut t = [0u64; 2];
    let mut block = [0u8; BLOCKBYTES];
    let key_only = key.is_some() && input.is_empty();
    if let Some(key) = key {
        block[..key.len()].copy_from_slice(key);
        if !key_only {
            increment_counter(&mut t, BLOCKBYTES);
            compress(&mut h, &t, &[0, 0], &block);
        }
    }
    while input.len() > BLOCKBYTES
        && let Some((block, rest)) = input.split_first_chunk()
    {
        increment_counter(&mut t, BLOCKBYTES);
        compress(&mut h, &t, &[0, 0], block);
        input = rest;
    }

    let last = if let Ok(last) = input.try_into() {
        last
    } else {
        if !key_only {
            block[..input.len()].copy_from_slice(input);
            if key.is_some() {
                block[input.len()..].fill(0);
            }
        }
        &block
    };
    increment_counter(&mut t, if key_only { BLOCKBYTES } else { input.len() });
    compress(&mut h, &t, &[u64::MAX, 0], last);

    write_digest(output, &h);
    zeroize_bytes(&mut block);
    zeroize_u64s(&mut h);
}

/// The IV adjusted by the parameter block: its first word (`digest_length |
/// key_length << 8 | fanout << 16 | depth << 24`), salt in words 4 and 5, and
/// personalization in words 6 and 7.
fn param_iv(
    output_len: usize,
    key_len: usize,
    salt: Option<&[u8; SALTBYTES]>,
    personal: Option<&[u8; PERSONALBYTES]>,
) -> [u64; 8] {
    let mut h = IV;
    h[0] ^= (output_len as u64) | ((key_len as u64) << 8) | (1 << 16) | (1 << 24);
    if let Some(salt) = salt {
        h[4] ^= load_u64_le(&salt[..8]);
        h[5] ^= load_u64_le(&salt[8..]);
    }
    if let Some(personal) = personal {
        h[6] ^= load_u64_le(&personal[..8]);
        h[7] ^= load_u64_le(&personal[8..]);
    }
    h
}

pub(crate) fn hash(output: &mut [u8], input: &[u8], key: Option<&[u8]>) -> Result<(), Error> {
    validate_length!(max OUTBYTES, output.len(), crate::ErrorContext::Blake2bOutput);
    validate_length!(
        1,
        OUTBYTES,
        output.len(),
        crate::ErrorContext::Blake2bOutput
    );
    let key_len = key.map_or(0, <[u8]>::len);
    validate_length!(max KEYBYTES, key_len, crate::ErrorContext::Blake2bKey);
    let h = param_iv(output.len(), key_len, None, None);
    hash_whole(output, h, key, input);
    Ok(())
}

/// Keyed BLAKE2b of the empty message with `salt` and `personal` (the
/// `crypto_kdf` construction): the padded key block is the only block, so this
/// is one compression.
pub(crate) fn hash_key_only(
    output: &mut [u8],
    key: &[u8],
    salt: &[u8; SALTBYTES],
    personal: &[u8; PERSONALBYTES],
) -> Result<(), Error> {
    validate_length!(
        1,
        OUTBYTES,
        output.len(),
        crate::ErrorContext::Blake2bOutput
    );
    validate_length!(1, KEYBYTES, key.len(), crate::ErrorContext::Blake2bKey);
    let h = param_iv(output.len(), key.len(), Some(salt), Some(personal));
    hash_whole(output, h, Some(key), &[]);
    Ok(())
}

/// Fills `output` (5 bytes or more) with the Argon2 long BLAKE2b:
/// `H(len ‖ input)` for up to 64 bytes, otherwise a chain of 64-byte
/// hashes each contributing its first half. Only Argon2, which needs
/// `alloc`, uses it.
#[cfg(feature = "alloc")]
pub(crate) fn longhash(output: &mut [u8], input: &[u8]) -> Result<(), Error> {
    assert!(output.len() > 4);
    assert!(output.len() <= u32::MAX as usize);

    let outlen = output.len() as u32;
    let outlen_bytes = outlen.to_le_bytes();

    // Work on the state inside `init`'s result: `?` and `finalize` by value
    // would each move it, leaving unwiped copies of the buffered input (the
    // Argon2 seed block) or of the chaining value. The `Result` drops (wipes)
    // the one copy here.
    let mut state = State::init(
        core::cmp::min(outlen, OUTBYTES as u32) as u8,
        None,
        None,
        None,
    );
    let Ok(inner) = &mut state else {
        return state.map(|_| ());
    };
    inner.update(&outlen_bytes);
    inner.update(input);

    if outlen as usize <= OUTBYTES {
        return inner.finalize_in_place(output);
    }

    // The chain `V_i` is secret; its two buffers go by reference to
    // `hash` (out of line) and are wiped once, below.
    let mut in_buffer = [0u8; OUTBYTES];
    let mut out_buffer = [0u8; OUTBYTES];
    let result = 'chain: {
        if let Err(e) = inner.finalize_in_place(&mut output[..OUTBYTES]) {
            break 'chain Err(e);
        }
        in_buffer.copy_from_slice(&output[..OUTBYTES]);

        let outlen = output.len() - HALFOUTBYTES;
        let chunk_count = if outlen.is_multiple_of(HALFOUTBYTES) {
            outlen / HALFOUTBYTES - 2
        } else {
            outlen / HALFOUTBYTES - 1
        };
        let end = chunk_count * HALFOUTBYTES;
        let (start, end) = output[HALFOUTBYTES..].split_at_mut(end);

        for chunk in start.as_chunks_mut::<HALFOUTBYTES>().0 {
            if let Err(e) = hash(&mut out_buffer, &in_buffer, None) {
                break 'chain Err(e);
            }
            chunk.copy_from_slice(&out_buffer[..HALFOUTBYTES]);
            in_buffer.copy_from_slice(&out_buffer);
        }
        hash(end, &in_buffer, None)
    };
    zeroize_bytes(&mut in_buffer);
    zeroize_bytes(&mut out_buffer);
    result
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use serde::Deserialize;

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::pattern;

    #[cfg(feature = "nightly")]
    extern crate test;

    static_assertions::assert_impl_all!(State: ZeroizeOnDrop);
    const _: () = assert!(core::mem::needs_drop::<State>());

    #[derive(Deserialize)]
    struct TestVector {
        #[serde(rename = "in")]
        input: String,
        key: String,
        out: String,
    }

    static TEST_VECTORS: LazyLock<Vec<TestVector>> = LazyLock::new(|| {
        serde_json::from_str(include_str!("test-vectors/blake2b-test-vectors.json")).unwrap()
    });

    /// Lengths around the block boundaries and a few longer messages.
    const LENS: [usize; 17] = [
        0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256, 257, 383, 384, 1000, 4096,
    ];

    /// `message` through a [`State`], cut at the ascending `cuts` with an empty
    /// update after every piece.
    pub(super) fn chunked(
        outlen: usize,
        message: &[u8],
        key: Option<&[u8]>,
        salt: Option<&[u8; SALTBYTES]>,
        personal: Option<&[u8; PERSONALBYTES]>,
        cuts: &[usize],
    ) -> Vec<u8> {
        let mut state = State::init(outlen as u8, key, salt, personal).expect("init");
        let mut start = 0;
        for cut in cuts.iter().copied().chain([message.len()]) {
            let cut = cut.min(message.len());
            state.update(&message[start..cut]);
            state.update(&[]);
            start = cut;
        }
        let mut out = vec![0u8; outlen];
        state.finalize(&mut out).expect("finalize");
        out
    }

    /// The official known answers, all with 64-byte output.
    #[test]
    fn test_vectors() {
        for vector in TEST_VECTORS.iter() {
            let key = hex::decode(&vector.key).expect("key hex");
            let key = (!key.is_empty()).then_some(key.as_slice());
            let input = hex::decode(&vector.input).expect("input hex");
            let expected = hex::decode(&vector.out).expect("out hex");

            let mut state = State::init(64, key, None, None).expect("init");
            state.update(&input);
            let mut output = [0u8; 64];
            state.finalize(&mut output).expect("finalize");
            assert_eq!(output.as_slice(), expected);

            hash(&mut output, &input, key).expect("hash");
            assert_eq!(output.as_slice(), expected, "hash, len {}", input.len());
        }
    }

    /// Once the key block or a buffered block has been compressed, only input
    /// still to be processed is in the buffer.
    #[test]
    fn test_update_wipes_processed_input() {
        let pending = |state: &State, input: &[u8]| {
            assert_eq!(state.buflen, input.len());
            assert_eq!(&state.buf[..input.len()], input);
            assert!(state.buf[input.len()..].iter().all(|&byte| byte == 0));
        };
        let mut state = State::init(64, Some(&[0xaa; KEYBYTES]), None, None).expect("init");
        state.update(&[1; 3]);
        pending(&state, &[1; 3]);
        state.update(&[2; BLOCKBYTES]);
        pending(&state, &[2; 3]);
        state.update(&[3; 2 * BLOCKBYTES]);
        pending(&state, &[3; 3]);
    }

    /// The one-shot functions, which compress without a [`State`], match it for
    /// every output length and key length around the block boundaries.
    #[test]
    fn test_one_shot_matches_state() {
        let key = pattern(KEYBYTES);
        for len in LENS {
            let message = pattern(len);
            for outlen in [1, 16, 31, 32, 33, 48, 63, 64] {
                for key in [None, Some(&key[..1]), Some(&key[..32]), Some(&key[..64])] {
                    let mut actual = vec![0u8; outlen];
                    hash(&mut actual, &message, key).expect("hash");
                    let expected = chunked(outlen, &message, key, None, None, &[]);
                    assert_eq!(actual, expected, "len {len}, outlen {outlen}, key {key:?}");
                }
            }
        }
        assert!(hash(&mut [], b"x", None).is_err());
        assert!(hash(&mut [0u8; 65], b"x", None).is_err());

        let salt = [0x11u8; SALTBYTES];
        let personal = [0x22u8; PERSONALBYTES];
        for keylen in 1..=KEYBYTES {
            for outlen in [1, 16, 32, 64] {
                let key = &key[..keylen];
                let mut actual = vec![0u8; outlen];
                hash_key_only(&mut actual, key, &salt, &personal).expect("keyed");
                let expected = chunked(outlen, &[], Some(key), Some(&salt), Some(&personal), &[]);
                assert_eq!(actual, expected, "keylen {keylen} outlen {outlen}");
            }
        }
        assert!(hash_key_only(&mut [0u8; 32], &[], &salt, &personal).is_err());
        assert!(hash_key_only(&mut [0u8; 32], &[0u8; 65], &salt, &personal).is_err());
        assert!(hash_key_only(&mut [], &key[..32], &salt, &personal).is_err());
    }

    #[test]
    fn test_state_is_independent_of_chunking() {
        let key = pattern(KEYBYTES);
        let salt = [0x5au8; SALTBYTES];
        let personal = [0xa5u8; PERSONALBYTES];
        for len in LENS {
            let message = pattern(len);
            for (key, salt, personal) in [
                (None, None, None),
                (Some(&key[..17]), None, None),
                (Some(&key[..64]), Some(&salt), Some(&personal)),
                (None, Some(&salt), Some(&personal)),
            ] {
                let expected = chunked(64, &message, key, salt, personal, &[]);
                for cuts in [
                    &[1, 63, 64, 65][..],
                    &[127, 128, 129, 256],
                    &[200, 201, 500],
                ] {
                    let actual = chunked(64, &message, key, salt, personal, cuts);
                    assert_eq!(actual, expected, "len {len}, cuts {cuts:?}, key {key:?}");
                }
            }
        }
    }

    #[test]
    fn rejects_key_lengths_that_do_not_fit_in_u8() {
        let key = [0u8; 256];
        let error = State::init(64, Some(&key), None, None).expect_err("key should be rejected");

        assert!(matches!(
            error,
            Error::InvalidLength {
                context: crate::ErrorContext::Blake2bKey,
                actual: 256,
                constraint: crate::LengthConstraint::AtMost(KEYBYTES),
            }
        ));
    }

    /// The 128-bit byte counter: the low word wraps and carries exactly one
    /// into the high word, only when it overflows (RFC 7693 §2.3 `t`).
    #[test]
    fn test_increment_counter_carries_into_high_word() {
        let mut t = [u64::MAX - 64, 0];
        increment_counter(&mut t, 64);
        assert_eq!(
            t,
            [u64::MAX, 0],
            "filling the low word exactly does not carry"
        );
        increment_counter(&mut t, 1);
        assert_eq!(t, [0, 1], "one more wraps the low word and carries");
        increment_counter(&mut t, BLOCKBYTES);
        assert_eq!(t, [BLOCKBYTES as u64, 1]);

        let mut t = [u64::MAX - 64, 7];
        increment_counter(&mut t, BLOCKBYTES);
        assert_eq!(t, [63, 8], "a block straddling the wrap carries once");

        let mut t = [u64::MAX, u64::MAX];
        increment_counter(&mut t, 1);
        assert_eq!(t, [0, 0], "the full 128-bit counter wraps silently");
    }

    #[cfg(feature = "nightly")]
    #[bench]
    fn blake2b_bench(b: &mut test::Bencher) {
        use crate::rng::copy_randombytes;
        let mut input = vec![0u8; 694200];
        copy_randombytes(&mut input);

        b.iter(|| {
            let mut state = State::init(64, None, None, None).expect("init");
            state.update(test::black_box(&input));

            let mut output = [0u8; 64];
            state.finalize(&mut output).expect("finalize");
            test::black_box(&output);
        });
    }
}

#[cfg(all(test, dryoc_native_tests))]
mod native_tests {
    use libc::{c_uchar, size_t};

    use super::*;
    use crate::rng::copy_randombytes;
    use crate::test_prelude::*;
    use crate::utils::test_util::pattern;

    #[cfg(feature = "nightly")]
    extern crate test;

    /// libsodium's internal `blake2b_state`.
    #[repr(C)]
    #[derive(Debug)]
    struct B2state {
        h: [u64; 8],
        t: [u64; 2],
        f: [u64; 2],
        buf: [c_uchar; 256],
        buflen: size_t,
        last_node: u8,
    }

    impl B2state {
        /// All zeros, for `blake2b_init` or `blake2b_init_key` to fill.
        fn new() -> Self {
            Self {
                h: [0u64; 8],
                t: [0u64; 2],
                f: [0u64; 2],
                buf: [0u8; 256],
                buflen: 0,
                last_node: 0,
            }
        }
    }

    unsafe extern "C" {
        fn blake2b_init(S: *mut B2state, outlen: c_uchar);
        fn blake2b_init_key(S: *mut B2state, outlen: c_uchar, key: *const u8, keylen: c_uchar);
        fn blake2b_update(S: *mut B2state, input: *const u8, inlen: u64);
        fn blake2b_final(S: *mut B2state, output: *mut u8, outlen: u64);
        #[cfg(feature = "alloc")]
        fn blake2b_long(pout: *mut u8, outlen: usize, input: *const u8, inlen: usize);
    }

    #[test]
    fn test_b2() {
        crate::native_test_util::init();
        let mut s = B2state::new();

        for i in 0..512 {
            unsafe { blake2b_init(&mut s, 64) };

            let mut state = State::init(64, None, None, None).expect("init");

            let mut block = vec![0u8; i];
            copy_randombytes(&mut block);

            unsafe { blake2b_update(&mut s, block.as_ptr(), block.len() as u64) };

            state.update(&block);

            unsafe { blake2b_update(&mut s, block.as_ptr(), block.len() as u64) };

            state.update(&block);

            let mut output = [0u8; 64];
            let mut so_output = [0u8; 64];

            unsafe { blake2b_final(&mut s, so_output.as_mut_ptr(), so_output.len() as u64) };

            state.finalize(&mut output).ok();

            assert_eq!(output, so_output);
        }
    }

    #[test]
    fn test_b2_key() {
        crate::native_test_util::init();
        let mut s = B2state::new();

        let mut key = [0u8; 32];
        copy_randombytes(&mut key);
        let mut block = [0u8; 256];
        copy_randombytes(&mut block);

        unsafe { blake2b_init_key(&mut s, 64, &key as *const u8, key.len() as u8) };

        let mut state = State::init(64, Some(&key), None, None).expect("init");

        unsafe { blake2b_update(&mut s, &block as *const u8, block.len() as u64) };

        state.update(&block);

        unsafe { blake2b_update(&mut s, &block as *const u8, block.len() as u64) };

        state.update(&block);

        let mut output = [0u8; 64];
        let mut so_output = [0u8; 64];

        unsafe { blake2b_final(&mut s, so_output.as_mut_ptr(), so_output.len() as u64) };

        state.finalize(&mut output).ok();

        assert_eq!(output, so_output);
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn test_blake2b_long() {
        crate::native_test_util::init();
        for i in 5..320 {
            let mut input = vec![0u8; i - 5_usize];
            let mut output = vec![0u8; i];
            let mut so_output = output.clone();
            copy_randombytes(&mut input);

            longhash(&mut output, &input).expect("longhash failed");

            unsafe {
                blake2b_long(
                    so_output.as_mut_ptr(),
                    so_output.len(),
                    input.as_ptr(),
                    input.len(),
                )
            };

            assert_eq!(output, so_output);
        }
    }

    #[test]
    #[cfg(feature = "alloc")]
    fn test_blake2b_long_rand_length() {
        crate::native_test_util::init();
        let random_u32 = || {
            let mut bytes = [0u8; 4];
            copy_randombytes(&mut bytes);
            u32::from_le_bytes(bytes)
        };

        for _ in 0..25 {
            let mut input = vec![0u8; (random_u32() % 1000) as usize];
            let mut output = vec![0u8; (random_u32() % 1000 + 64) as usize];
            let mut so_output = output.clone();
            copy_randombytes(&mut input);

            longhash(&mut output, &input).expect("longhash failed");

            unsafe {
                blake2b_long(
                    so_output.as_mut_ptr(),
                    so_output.len(),
                    input.as_ptr(),
                    input.len(),
                )
            };

            assert_eq!(output, so_output);
        }
    }

    /// With the byte counter preset just below `u64::MAX` on both sides,
    /// the blocks that follow carry into the high counter word, which
    /// the compression mixes in (`v[13] ^= t[1]`): a backend that
    /// dropped or mis-carried the high word diverges from libsodium
    /// here and nowhere in the ordinary vectors.
    #[test]
    fn test_counter_carry_matches_libsodium() {
        crate::native_test_util::init();
        let message = pattern(3 * BLOCKBYTES);
        for len in [
            BLOCKBYTES + 1,
            2 * BLOCKBYTES,
            2 * BLOCKBYTES + 1,
            3 * BLOCKBYTES,
        ] {
            for t in [[u64::MAX - 64, 0], [u64::MAX - BLOCKBYTES as u64, 0xdead]] {
                let mut s = B2state::new();
                unsafe { blake2b_init(&mut s, 64) };
                s.t = t;
                unsafe { blake2b_update(&mut s, message.as_ptr(), len as u64) };
                let mut so_output = [0u8; 64];
                unsafe { blake2b_final(&mut s, so_output.as_mut_ptr(), 64) };

                let mut state = State::init(64, None, None, None).expect("init");
                state.set_counter(t);
                state.update(&message[..len]);
                let mut output = [0u8; 64];
                state.finalize(&mut output).expect("finalize");

                assert_eq!(output, so_output, "len {len}, t {t:x?}");
            }
        }
    }

    /// libsodium's `crypto_generichash_blake2b` on the same 694,200-byte
    /// input as `blake2b_bench`, so the two rows are directly comparable.
    #[cfg(feature = "nightly")]
    #[bench]
    fn libsodium_blake2b_bench(b: &mut test::Bencher) {
        crate::native_test_util::init();

        let mut input = vec![0u8; 694200];
        copy_randombytes(&mut input);
        let mut output = [0u8; 64];

        b.iter(|| {
            // SAFETY: `output` and `input` are valid for the lengths passed
            // and the key pointer is null with a zero length.
            let rc = unsafe {
                libsodium_sys::crypto_generichash_blake2b(
                    output.as_mut_ptr(),
                    output.len(),
                    test::black_box(input.as_ptr()),
                    input.len() as u64,
                    core::ptr::null(),
                    0,
                )
            };
            assert_eq!(rc, 0);
            test::black_box(&output);
        });
    }

    fn libsodium(
        outlen: usize,
        message: &[u8],
        key: Option<&[u8]>,
        salt: Option<&[u8; SALTBYTES]>,
        personal: Option<&[u8; PERSONALBYTES]>,
    ) -> Vec<u8> {
        crate::native_test_util::init();
        let mut out = vec![0u8; outlen];
        // SAFETY: every pointer is valid for the length passed alongside it
        // (or null with a zero length for the key; libsodium treats a null
        // salt or personalization as all zeros).
        let rc = unsafe {
            libsodium_sys::crypto_generichash_blake2b_salt_personal(
                out.as_mut_ptr(),
                outlen,
                message.as_ptr(),
                message.len() as u64,
                key.map_or(core::ptr::null(), <[u8]>::as_ptr),
                key.map_or(0, <[u8]>::len),
                salt.map_or(core::ptr::null(), |salt| salt.as_ptr()),
                personal.map_or(core::ptr::null(), |personal| personal.as_ptr()),
            )
        };
        assert_eq!(rc, 0);
        out
    }

    /// `crypto_generichash_blake2b_salt_personal` over every parameter-block
    /// field: output length, key length, salt and personalization, at the block
    /// boundaries.
    #[test]
    fn test_parameter_matrix_matches_libsodium() {
        let key: Vec<u8> = (0..KEYBYTES as u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let salt: [u8; SALTBYTES] = core::array::from_fn(|i| 0xa0 + i as u8);
        let personal: [u8; PERSONALBYTES] = core::array::from_fn(|i| 0x50 + i as u8);

        for len in [0, 127, 128, 129, 256] {
            let message = pattern(len);
            for outlen in [1, 31, 32, 33, 63, 64] {
                for keylen in [0, 1, 32, 64] {
                    let key = (keylen > 0).then(|| &key[..keylen]);
                    for (salt, personal) in [(None, None), (Some(&salt), Some(&personal))] {
                        let expected = libsodium(outlen, &message, key, salt, personal);
                        let label = format!(
                            "len {len}, outlen {outlen}, keylen {keylen}, salted {}",
                            salt.is_some()
                        );
                        for cuts in [&[][..], &[1, 128, 129]] {
                            let actual =
                                tests::chunked(outlen, &message, key, salt, personal, cuts);
                            assert_eq!(actual, expected, "{label}, cuts {cuts:?}");
                        }
                        if salt.is_none() {
                            let mut actual = vec![0u8; outlen];
                            hash(&mut actual, &message, key).expect("hash");
                            assert_eq!(actual, expected, "hash, {label}");
                        }
                        if let (0, Some(key), Some(salt), Some(personal)) =
                            (len, key, salt, personal)
                        {
                            let mut actual = vec![0u8; outlen];
                            hash_key_only(&mut actual, key, salt, personal).expect("keyed");
                            assert_eq!(actual, expected, "hash_key_only, {label}");
                        }
                    }
                }
            }
        }
    }
}
