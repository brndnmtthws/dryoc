use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    BLOCKBYTES, IV, KEYBYTES, OUTBYTES, PERSONALBYTES, Params, SALTBYTES, blake2b_longhash,
    increment_counter,
};
use crate::error::Error;
use crate::utils::{load_u64_le, zeroize_bytes, zeroize_u64s};

#[derive(Clone, Debug)]
pub struct State {
    h: [u64; 8],
    t: [u64; 2],
    f: [u64; 2],
    last_node: u8,
    buf: [u8; BLOCKBYTES],
    buflen: usize,
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        self.h.zeroize();
        self.t.zeroize();
        self.f.zeroize();
        self.last_node.zeroize();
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
            last_node: 0,
            buf: [0u8; BLOCKBYTES],
            buflen: 0,
        }
    }
}

/// One BLAKE2b `G` mixing step on four state words with two message words.
#[cfg(any(
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    miri,
    test
))]
macro_rules! g {
    ($v:ident, $a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
        $v[$a] = $v[$a].wrapping_add($v[$b]).wrapping_add($x);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(32);
        $v[$c] = $v[$c].wrapping_add($v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(24);
        $v[$a] = $v[$a].wrapping_add($v[$b]).wrapping_add($y);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(16);
        $v[$c] = $v[$c].wrapping_add($v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(63);
    };
}

/// One full BLAKE2b round; `$s*` are the SIGMA permutation entries for the
/// round, spelled out as literals so every index is a compile-time constant.
#[cfg(any(
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    miri,
    test
))]
macro_rules! round {
    (
        $v:ident,
        $m:ident,
        $s0:literal,
        $s1:literal,
        $s2:literal,
        $s3:literal,
        $s4:literal,
        $s5:literal,
        $s6:literal,
        $s7:literal,
        $s8:literal,
        $s9:literal,
        $s10:literal,
        $s11:literal,
        $s12:literal,
        $s13:literal,
        $s14:literal,
        $s15:literal
    ) => {
        g!($v, 0, 4, 8, 12, $m[$s0], $m[$s1]);
        g!($v, 1, 5, 9, 13, $m[$s2], $m[$s3]);
        g!($v, 2, 6, 10, 14, $m[$s4], $m[$s5]);
        g!($v, 3, 7, 11, 15, $m[$s6], $m[$s7]);
        g!($v, 0, 5, 10, 15, $m[$s8], $m[$s9]);
        g!($v, 1, 6, 11, 12, $m[$s10], $m[$s11]);
        g!($v, 2, 7, 8, 13, $m[$s12], $m[$s13]);
        g!($v, 3, 4, 9, 14, $m[$s14], $m[$s15]);
    };
}

/// The twelve BLAKE2b rounds over the working state `v` with the message
/// words of `block`.
///
/// `#[inline(always)]`, as are the rounds it selects: out of line (at
/// opt-level `z`, once there is a second caller) they would take the working
/// state `v` through memory.
#[cfg(any(not(target_arch = "x86_64"), miri, test))]
#[inline(always)]
fn rounds(v: &mut [u64; 16], block: &[u8; BLOCKBYTES]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    super::blake2b_aarch64::rounds(v, block);
    #[cfg(any(not(all(target_arch = "aarch64", target_endian = "little")), miri))]
    rounds_portable(v, block);
}

#[cfg(any(
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    miri,
    test
))]
#[inline(always)]
fn rounds_portable(v: &mut [u64; 16], block: &[u8; BLOCKBYTES]) {
    // Spelled out: the `zip` loop this replaces stayed out of line at
    // opt-level `z` and `s`, taking the message words (the key, in a keyed
    // hash's first block) through a memory array.
    let (
        [
            c0,
            c1,
            c2,
            c3,
            c4,
            c5,
            c6,
            c7,
            c8,
            c9,
            c10,
            c11,
            c12,
            c13,
            c14,
            c15,
        ],
        [],
    ) = block.as_chunks::<8>()
    else {
        unreachable!("a block is sixteen words")
    };
    let m = [
        u64::from_le_bytes(*c0),
        u64::from_le_bytes(*c1),
        u64::from_le_bytes(*c2),
        u64::from_le_bytes(*c3),
        u64::from_le_bytes(*c4),
        u64::from_le_bytes(*c5),
        u64::from_le_bytes(*c6),
        u64::from_le_bytes(*c7),
        u64::from_le_bytes(*c8),
        u64::from_le_bytes(*c9),
        u64::from_le_bytes(*c10),
        u64::from_le_bytes(*c11),
        u64::from_le_bytes(*c12),
        u64::from_le_bytes(*c13),
        u64::from_le_bytes(*c14),
        u64::from_le_bytes(*c15),
    ];
    round!(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(v, m, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
    round!(v, m, 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4);
    round!(v, m, 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8);
    round!(v, m, 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13);
    round!(v, m, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9);
    round!(v, m, 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11);
    round!(v, m, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10);
    round!(v, m, 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5);
    round!(v, m, 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0);
    round!(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(v, m, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
}

/// Compresses `block` into `sh`, on x86-64 with the kernel for the running CPU.
///
/// Out of line at opt-level `z` (on x86-64 at every level), which adds no
/// copy: it only gets `&mut` to the chaining value it updates (the state's
/// own, or `hash_whole`'s wiped one) and `&` to the block.
#[inline]
fn compress(sh: &mut [u64; 8], st: &[u64; 2], sf: &[u64; 2], block: &[u8; BLOCKBYTES]) {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    super::blake2b_x86_64::detect().compress(sh, *st, *sf, block);
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    compress_portable(sh, st, sf, block);
}

/// One BLAKE2b compression without the x86-64 kernels.
///
/// The working state `v` and the message words only flow through inlined
/// rounds with constant indices, so they live in registers and compiler
/// spill slots, which are out of Rust's reach and are not wiped.
#[cfg(any(not(target_arch = "x86_64"), miri, test))]
#[inline]
fn compress_portable(sh: &mut [u64; 8], st: &[u64; 2], sf: &[u64; 2], block: &[u8; BLOCKBYTES]) {
    let mut v = [
        sh[0],
        sh[1],
        sh[2],
        sh[3],
        sh[4],
        sh[5],
        sh[6],
        sh[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        st[0] ^ IV[4],
        st[1] ^ IV[5],
        sf[0] ^ IV[6],
        sf[1] ^ IV[7],
    ];

    rounds(&mut v, block);

    // Spelled out: at opt-level `z` a loop over `i` kept `v` in a stack
    // array.
    sh[0] ^= v[0] ^ v[8];
    sh[1] ^= v[1] ^ v[9];
    sh[2] ^= v[2] ^ v[10];
    sh[3] ^= v[3] ^ v[11];
    sh[4] ^= v[4] ^ v[12];
    sh[5] ^= v[5] ^ v[13];
    sh[6] ^= v[6] ^ v[14];
    sh[7] ^= v[7] ^ v[15];
}

impl State {
    fn init_param(params: &Params) -> Self {
        let mut state = Self::default();
        state.init0();

        let pslice = params.as_bytes();

        for i in 0..8 {
            state.h[i] ^= load_u64_le(&pslice[(8 * i)..(8 * i + 8)]);
        }

        state
    }

    fn init0(&mut self) {
        self.h[..8].copy_from_slice(&IV);
    }

    pub(crate) fn init(
        outlen: u8,
        key: Option<&[u8]>,
        salt: Option<&[u8; SALTBYTES]>,
        personal: Option<&[u8; PERSONALBYTES]>,
    ) -> Result<State, Error> {
        let params = Params::new(outlen, key, salt, personal)?;
        let mut state = Self::init_param(&params);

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

        if self.is_lastblock() {
            return Err(Error::invalid_state(crate::ErrorContext::Blake2b));
        }

        increment_counter(&mut self.t, self.buflen);
        self.set_lastblock();
        self.buf[self.buflen..].fill(0);
        compress(&mut self.h, &self.t, &self.f, &self.buf);

        write_digest(output, &self.h);

        Ok(())
    }

    /// Presets the byte counter so a short message drives its low word
    /// across `u64::MAX` (see
    /// `native_tests::test_counter_carry_matches_libsodium`).
    #[cfg(all(test, dryoc_native_tests))]
    pub(crate) fn set_counter(&mut self, t: [u64; 2]) {
        self.t = t;
    }

    fn set_lastnode(&mut self) {
        self.f[1] = -1i64 as u64;
    }

    fn is_lastblock(&self) -> bool {
        self.f[0] != 0
    }

    fn set_lastblock(&mut self) {
        if self.last_node != 0 {
            self.set_lastnode();
        }
        self.f[0] = -1i64 as u64;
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

/// The IV adjusted by the parameter block's first word (`digest_length |
/// key_length << 8 | fanout << 16 | depth << 24`), which is all of it without
/// salt and personalization.
fn keyed_iv(output_len: usize, key_len: usize) -> [u64; 8] {
    let mut h = IV;
    h[0] ^= (output_len as u64) | ((key_len as u64) << 8) | (1 << 16) | (1 << 24);
    h
}

pub fn hash(output: &mut [u8], input: &[u8], key: Option<&[u8]>) -> Result<(), Error> {
    validate_length!(max OUTBYTES, output.len(), crate::ErrorContext::Blake2bOutput);
    validate_length!(
        1,
        OUTBYTES,
        output.len(),
        crate::ErrorContext::Blake2bOutput
    );
    let key_len = key.map_or(0, <[u8]>::len);
    validate_length!(max KEYBYTES, key_len, crate::ErrorContext::Blake2bKey);
    let h = keyed_iv(output.len(), key_len);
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
    // Salt is words 4 and 5 of the parameter block, personalization words 6
    // and 7.
    let mut h = keyed_iv(output.len(), key.len());
    h[4] ^= load_u64_le(&salt[..8]);
    h[5] ^= load_u64_le(&salt[8..]);
    h[6] ^= load_u64_le(&personal[..8]);
    h[7] ^= load_u64_le(&personal[8..]);
    hash_whole(output, h, Some(key), &[]);
    Ok(())
}

blake2b_longhash!();

#[cfg(test)]
mod tests {
    use crate::test_prelude::*;

    #[cfg(feature = "nightly")]
    extern crate test;

    use super::*;
    use crate::blake2b::test_util::for_each_vector;

    /// The register-scheduled AArch64 rounds agree with the portable rounds
    /// on random states and blocks.
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    #[test]
    fn test_rounds_match_portable() {
        let mut seed = 0x243f_6a88_85a3_08d3u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };
        for _ in 0..200 {
            let mut v = [0u64; 16];
            for word in &mut v {
                *word = next();
            }
            let mut block = [0u8; BLOCKBYTES];
            for chunk in block.as_chunks_mut::<8>().0 {
                *chunk = next().to_le_bytes();
            }
            let mut expected = v;
            rounds_portable(&mut expected, &block);
            rounds(&mut v, &block);
            assert_eq!(v, expected);
        }
    }

    /// Every supported x86-64 kernel agrees with the portable compression
    /// on random chaining states, counters, flags and blocks.
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn test_x86_64_compress_matches_portable() {
        let mut seed = 0x1319_8a2e_0370_7344u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };
        for kernel in super::super::blake2b_x86_64::Kernel::all() {
            for _ in 0..200 {
                let h: [u64; 8] = core::array::from_fn(|_| next());
                let t = [next(), next()];
                let f = [next(), next()];
                let mut block = [0u8; BLOCKBYTES];
                for chunk in block.as_chunks_mut::<8>().0 {
                    *chunk = next().to_le_bytes();
                }
                let mut expected = h;
                compress_portable(&mut expected, &t, &f, &block);
                let mut actual = h;
                kernel.compress(&mut actual, t, f, &block);
                assert_eq!(actual, expected, "{kernel:?}");
            }
        }
    }

    #[test]
    fn test_vectors() {
        for_each_vector(|key, input, expected| {
            let key = (!key.is_empty()).then_some(key);
            let mut state = State::init(64, key, None, None).expect("init");
            state.update(input);
            let mut output = [0u8; 64];
            state.finalize(&mut output).expect("finalize");
            assert_eq!(output.as_slice(), expected);
        });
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

    /// The one-shot `hash` (single-block fast path for unkeyed messages of at
    /// most one block, buffered `State` otherwise) matches the official
    /// vectors and the `State` path for every output length and every
    /// message length around the block boundary.
    #[test]
    fn test_hash_one_shot_matches_state_path() {
        for_each_vector(|key, input, expected| {
            if key.is_empty() {
                let mut output = [0u8; 64];
                hash(&mut output, input, None).expect("hash");
                assert_eq!(output.as_slice(), expected, "vector len {}", input.len());
            }
        });
        let input: Vec<u8> = (0..=255u8)
            .map(|b| b.wrapping_mul(37).wrapping_add(11))
            .collect();
        for len in [0usize, 1, 63, 64, 127, 128, 129, 200, 255, 256] {
            for outlen in [1usize, 16, 31, 32, 33, 48, 63, 64] {
                let mut fast = vec![0u8; outlen];
                hash(&mut fast, &input[..len], None).expect("hash");
                let mut state = State::init(outlen as u8, None, None, None).expect("init");
                state.update(&input[..len]);
                let mut slow = vec![0u8; outlen];
                state.finalize(&mut slow).expect("finalize");
                assert_eq!(fast, slow, "len {len} outlen {outlen}");
            }
        }
        // Output length errors are unchanged.
        assert!(hash(&mut [], b"x", None).is_err());
        assert!(hash(&mut [0u8; 65], b"x", None).is_err());

        // Keyed empty-message hash with salt and personalization (the KDF
        // construction) against the `State` path for every key length.
        let salt: [u8; SALTBYTES] = input[..SALTBYTES].try_into().unwrap();
        let personal: [u8; PERSONALBYTES] = input[16..32].try_into().unwrap();
        for keylen in 1..=KEYBYTES {
            for outlen in [1usize, 16, 32, 64] {
                let key = &input[..keylen];
                let mut fast = vec![0u8; outlen];
                hash_key_only(&mut fast, key, &salt, &personal).expect("keyed");
                let state = State::init(outlen as u8, Some(key), Some(&salt), Some(&personal))
                    .expect("init");
                let mut slow = vec![0u8; outlen];
                state.finalize(&mut slow).expect("finalize");
                assert_eq!(fast, slow, "keylen {keylen} outlen {outlen}");
            }
        }
        assert!(hash_key_only(&mut [0u8; 32], &[], &salt, &personal).is_err());
        assert!(hash_key_only(&mut [0u8; 32], &[0u8; 65], &salt, &personal).is_err());
        assert!(hash_key_only(&mut [], &input[..32], &salt, &personal).is_err());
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

    #[cfg(dryoc_native_tests)]
    mod native_tests {
        use libc::*;

        use super::*;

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
            use crate::rng::copy_randombytes;

            let mut s = B2state {
                h: [0u64; 8],
                t: [0u64; 2],
                f: [0u64; 2],
                buf: [0u8; 256],
                buflen: 0,
                last_node: 0,
            };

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
            use crate::rng::copy_randombytes;

            let mut s = B2state {
                h: [0u64; 8],
                t: [0u64; 2],
                f: [0u64; 2],
                buf: [0u8; 256],
                buflen: 0,
                last_node: 0,
            };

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
            use crate::rng::copy_randombytes;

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
            use crate::rng::copy_randombytes;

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
            let message: Vec<u8> = (0..3 * BLOCKBYTES as u32)
                .map(|i| (i * 31 % 251) as u8)
                .collect();
            for len in [
                BLOCKBYTES + 1,
                2 * BLOCKBYTES,
                2 * BLOCKBYTES + 1,
                3 * BLOCKBYTES,
            ] {
                for t in [[u64::MAX - 64, 0], [u64::MAX - BLOCKBYTES as u64, 0xdead]] {
                    let mut s = B2state {
                        h: [0u64; 8],
                        t: [0u64; 2],
                        f: [0u64; 2],
                        buf: [0u8; 256],
                        buflen: 0,
                        last_node: 0,
                    };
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
            use crate::rng::copy_randombytes;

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
    }
}
