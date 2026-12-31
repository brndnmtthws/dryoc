use crate::error::{Error, ErrorContext};

/// The ChaCha/Salsa20 "expand 32-byte k" constant, as four little-endian
/// words. Shared by the ChaCha20 and XSalsa20 stream ciphers and the
/// HChaCha20/HSalsa20 defaults in [`crate::classic::crypto_core`].
pub(crate) const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

/// Increments `bytes` in constant time, representing a large little-endian
/// integer; equivalent to `sodium_increment`.
#[inline]
pub fn increment_bytes(bytes: &mut [u8]) {
    let mut carry: u16 = 1;
    for b in bytes {
        carry += *b as u16;
        *b = (carry & 0xff) as u8;
        carry >>= 8;
    }
}

#[inline]
pub(crate) fn xor_buf(out: &mut [u8], in_: &[u8]) {
    let len = core::cmp::min(out.len(), in_.len());
    for i in 0..len {
        out[i] ^= in_[i];
    }
}

#[inline]
pub(crate) fn load_u64_le(bytes: &[u8]) -> u64 {
    (bytes[0] as u64)
        | ((bytes[1] as u64) << 8)
        | ((bytes[2] as u64) << 16)
        | ((bytes[3] as u64) << 24)
        | ((bytes[4] as u64) << 32)
        | ((bytes[5] as u64) << 40)
        | ((bytes[6] as u64) << 48)
        | ((bytes[7] as u64) << 56)
}

/// `bytes`, fewer than sixteen, then `end` and zeros, in little-endian order.
/// Overlapping loads cover `bytes` without a copy byte by byte.
#[inline]
pub(crate) fn load_padded_u128(bytes: &[u8], end: u8) -> u128 {
    let len = bytes.len();
    debug_assert!(len < 16);
    let end = u64::from(end);
    if let (Some(first), Some(last)) = (bytes.first_chunk(), bytes.last_chunk()) {
        let bits = 8 * (len - 8);
        // The shift by `64 - bits`, in two steps as that may be 64.
        let high = (u64::from_le_bytes(*last) >> 8) >> (56 - bits);
        u128::from(u64::from_le_bytes(*first)) | (u128::from(high | (end << bits)) << 64)
    } else if let (Some(first), Some(last)) = (bytes.first_chunk(), bytes.last_chunk()) {
        let last = u64::from(u32::from_le_bytes(*last)) << (8 * (len - 4));
        u128::from(u64::from(u32::from_le_bytes(*first)) | last | (end << (8 * len)))
    } else {
        let mut value = end << (8 * len);
        if let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) {
            value |= u64::from(first)
                | (u64::from(bytes[len / 2]) << (8 * (len / 2)))
                | (u64::from(last) << (8 * (len - 1)));
        }
        u128::from(value)
    }
}

/// Stores `value` in little-endian order, with one instruction on x86-64: a
/// sixteen-byte load soon afterwards has to wait for the store buffer to drain
/// if the value comes from two stores.
#[inline]
pub(crate) fn store_u128(bytes: &mut [u8; 16], value: u128) {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        use core::arch::x86_64::{_mm_set_epi64x, _mm_storeu_si128};

        // SAFETY: SSE2 is part of the x86-64 baseline. The `asm!` is empty; it
        // hides where the vector comes from, as LLVM would store the halves
        // separately. `bytes` is an exclusive reference to the sixteen bytes
        // that `_mm_storeu_si128`, which needs no alignment, writes.
        unsafe {
            let mut value = _mm_set_epi64x((value >> 64) as i64, value as i64);
            core::arch::asm!(
                "/* {} */",
                inout(xmm_reg) value,
                options(pure, nomem, nostack, preserves_flags),
            );
            _mm_storeu_si128(bytes.as_mut_ptr().cast(), value);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        *bytes = value.to_le_bytes();
    }
}

#[inline]
pub(crate) fn load_u32_le(bytes: &[u8]) -> u32 {
    (bytes[0] as u32)
        | ((bytes[1] as u32) << 8)
        | ((bytes[2] as u32) << 16)
        | ((bytes[3] as u32) << 24)
}

/// `bytes` as eight little-endian words. Spelled out and inlined so that the
/// stream ciphers' constructors build the keyed state in place: a separate
/// state array (filled through a `zip` and `copy_from_slice`) was a stack
/// copy of the key words, copied again into the result at opt-level `z` and
/// `s` and never wiped.
#[inline(always)]
pub(crate) fn load_key_words(bytes: &[u8; 32]) -> [u32; 8] {
    let words = bytes.as_chunks::<4>().0;
    [
        u32::from_le_bytes(words[0]),
        u32::from_le_bytes(words[1]),
        u32::from_le_bytes(words[2]),
        u32::from_le_bytes(words[3]),
        u32::from_le_bytes(words[4]),
        u32::from_le_bytes(words[5]),
        u32::from_le_bytes(words[6]),
        u32::from_le_bytes(words[7]),
    ]
}

/// Full 64x64-bit product from four 32x32-bit products. On wasm32 a plain
/// `u128` multiply calls `__multi3`, which writes its result to linear
/// memory. Keep the intermediate products in WebAssembly locals instead.
#[cfg(any(target_arch = "wasm32", test))]
#[inline(always)]
pub(crate) fn wasm_mul_wide(x: u64, y: u64) -> u128 {
    let (xl, xh) = (x & 0xffff_ffff, x >> 32);
    let (yl, yh) = (y & 0xffff_ffff, y >> 32);
    let ll = xl * yl;
    let lh = xl * yh;
    let hl = xh * yl;
    let hh = xh * yh;
    // At most `3 * (2^32 - 1)`, so no overflow.
    let mid = (ll >> 32) + (lh & 0xffff_ffff) + (hl & 0xffff_ffff);
    let lo = (ll & 0xffff_ffff) | (mid << 32);
    let hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    (u128::from(hi) << 64) | u128::from(lo)
}

#[inline]
pub(crate) fn pad16(n: usize) -> usize {
    (0x10 - (n % 16)) & 0xf
}

/// Splits `bytes` into a fixed-length prefix and the remainder.
///
/// Returns [`Error::InvalidLength`] with `context` when `bytes` is shorter
/// than `len`, as the Rustaceous `from_bytes` constructors do when the input is
/// too short for its authentication tag or signature.
pub(crate) fn split_prefix(
    bytes: &[u8],
    len: usize,
    context: ErrorContext,
) -> Result<(&[u8], &[u8]), Error> {
    if bytes.len() < len {
        Err(length_error!(context, bytes.len(), min len))
    } else {
        Ok(bytes.split_at(len))
    }
}

/// Splits `bytes` into the leading remainder and a fixed-length suffix.
///
/// Returns [`Error::InvalidLength`] with `context` when `bytes` is shorter
/// than `len`. See [`split_prefix`].
pub(crate) fn split_suffix(
    bytes: &[u8],
    len: usize,
    context: ErrorContext,
) -> Result<(&[u8], &[u8]), Error> {
    if bytes.len() < len {
        Err(length_error!(context, bytes.len(), min len))
    } else {
        Ok(bytes.split_at(bytes.len() - len))
    }
}

/// Zeroizes `bytes` with whole-vector stores. The `zeroize` crate issues one
/// volatile store per byte, which dominates the cost of small-message
/// operations whose state buffers are wiped on every call.
#[inline]
pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    zeroize_wide(bytes);
}

/// [`zeroize_bytes`] for `u64` words, such as Argon2's memory.
#[inline]
pub(crate) fn zeroize_u64s(words: &mut [u64]) {
    zeroize_wide(words);
}

/// [`zeroize_bytes`] for `u32` words, such as the ChaCha20 state wiped on every
/// drop.
#[inline]
pub(crate) fn zeroize_u32s(words: &mut [u32]) {
    zeroize_wide(words);
}

/// [`zeroize_bytes`] for ML-KEM's secret coefficients.
#[inline]
pub(crate) fn zeroize_i16s(words: &mut [i16]) {
    zeroize_wide(words);
}

/// Fills `values` with zeros, which [`zeroize::optimization_barrier`] then
/// observes. On these targets the barrier is an `asm!` that is given the
/// buffer's address and may read it, so the compiler cannot drop the stores
/// before it and is free to pick their width.
#[cfg(all(
    not(miri),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "loongarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "x86",
        target_arch = "x86_64",
    )
))]
#[inline]
fn zeroize_wide<T: zeroize::DefaultIsZeroes>(values: &mut [T]) {
    values.fill(T::default());
    zeroize::optimization_barrier(values);
}

/// Clears `values` with volatile stores, sixteen bytes at a time where the
/// alignment allows: elsewhere [`zeroize::optimization_barrier`] is only
/// [`core::hint::black_box`], which guarantees nothing.
#[cfg(not(all(
    not(miri),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "loongarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "x86",
        target_arch = "x86_64",
    )
)))]
#[inline]
fn zeroize_wide<T: zeroize::DefaultIsZeroes>(values: &mut [T]) {
    use zeroize::Zeroize;

    // SAFETY: `u128` has no bit-validity or padding requirements, and `T` is an
    // integer here, so viewing the 16-byte-aligned middle of the slice as
    // `u128`s is sound; `align_to_mut` returns disjoint views of `values`,
    // with the unaligned ends left as `T`s.
    let (head, words, tail) = unsafe { values.align_to_mut::<u128>() };
    head.zeroize();
    // Four stores per iteration: one per iteration spent most of a large
    // wipe (Argon2's memory) on the loop's own two instructions.
    let (groups, rest) = words.as_chunks_mut::<4>();
    for group in groups {
        for word in group {
            // SAFETY: `word` is a valid, aligned, exclusively borrowed `u128`.
            unsafe { core::ptr::write_volatile(word, 0) };
        }
    }
    for word in rest {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    tail.zeroize();
    zeroize::optimization_barrier(values);
}

/// Fixed-size secret buffers that [`WideZeroizing`] wipes with
/// [`zeroize_bytes`] or [`zeroize_i16s`].
pub(crate) trait WideZeroize {
    fn wide_zeroize(&mut self);
}

impl<const L: usize> WideZeroize for [u8; L] {
    fn wide_zeroize(&mut self) {
        zeroize_bytes(self);
    }
}

impl<const L: usize, const M: usize> WideZeroize for [[u8; L]; M] {
    fn wide_zeroize(&mut self) {
        zeroize_bytes(self.as_flattened_mut());
    }
}

impl<const L: usize, const M: usize, const K: usize> WideZeroize for [[[u8; L]; M]; K] {
    fn wide_zeroize(&mut self) {
        zeroize_bytes(self.as_flattened_mut().as_flattened_mut());
    }
}

impl<const L: usize> WideZeroize for [i16; L] {
    fn wide_zeroize(&mut self) {
        zeroize_i16s(self);
    }
}

impl<const L: usize, const M: usize> WideZeroize for [[i16; L]; M] {
    fn wide_zeroize(&mut self) {
        zeroize_i16s(self.as_flattened_mut());
    }
}

/// [`zeroize::Zeroizing`] for [`WideZeroize`] buffers: wiped on drop with
/// whole-vector stores instead of one volatile store per element.
pub(crate) struct WideZeroizing<T: WideZeroize>(T);

impl<T: WideZeroize> WideZeroizing<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: WideZeroize> core::ops::Deref for WideZeroizing<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: WideZeroize> core::ops::DerefMut for WideZeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: WideZeroize> Drop for WideZeroizing<T> {
    fn drop(&mut self) {
        self.0.wide_zeroize();
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    /// Check limb and carry boundaries and pseudo-random words.
    #[test]
    fn wasm_mul_wide_matches_u128_product() {
        use crate::test_prelude::*;

        let edges = [
            0,
            1,
            u64::from(u32::MAX),
            1 << 32,
            (1 << 33) - 1, // Squaring this carries 2 out of the middle word.
            (1 << 44) - 1,
            (1 << 49) - 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        let mut rng = test_util::XorShift64::new(0x243f_6a88_85a3_08d3);
        let words: Vec<u64> = edges
            .into_iter()
            .chain((0..64).map(|_| rng.next_u64()))
            .collect();
        for &x in &words {
            for &y in &words {
                assert_eq!(
                    wasm_mul_wide(x, y),
                    u128::from(x) * u128::from(y),
                    "{x:#x} * {y:#x}"
                );
            }
        }
    }

    #[test]
    fn test_padded_u128_round_trip() {
        let input: [u8; 16] = core::array::from_fn(|i| 0x81 + i as u8 * 7);
        for start in 0..16 {
            for end in start..=start.max(15) {
                let mut expected = [0u8; 16];
                expected[..end - start].copy_from_slice(&input[start..end]);
                expected[end - start] = 0x80;
                let value = load_padded_u128(&input[start..end], 0x80);
                assert_eq!(value, u128::from_le_bytes(expected), "{start}..{end}");
                let mut stored = [0xff; 16];
                store_u128(&mut stored, value);
                assert_eq!(stored, expected, "{start}..{end}");
            }
        }
    }

    /// Checks that `zeroize` clears exactly the range it is given, for every
    /// start in `starts` and length in `lens` within a `buffer` of `fill`.
    fn assert_clears_exactly<T: Copy + Default + PartialEq>(
        buffer: &mut [T],
        fill: T,
        starts: core::ops::Range<usize>,
        lens: &[usize],
        zeroize: fn(&mut [T]),
    ) {
        for start in starts {
            for &len in lens {
                let range = start..start + len;
                buffer.fill(fill);
                zeroize(&mut buffer[range.clone()]);
                for (i, &value) in buffer.iter().enumerate() {
                    let expected = if range.contains(&i) {
                        T::default()
                    } else {
                        fill
                    };
                    assert!(value == expected, "element {i} after zeroizing {range:?}");
                }
            }
        }
    }

    #[test]
    fn test_zeroize_u64s_covers_unaligned_ends_and_odd_lengths() {
        let lens = [0, 1, 2, 3, 4, 7, 8, 9, 16];
        assert_clears_exactly(
            &mut [0u64; 19],
            0xa5a5_a5a5_a5a5_a5a5,
            0..3,
            &lens,
            zeroize_u64s,
        );
    }

    /// The starts within a 16-byte-aligned buffer put the `u128` middle at each
    /// of the four `u32` positions, and the lengths are around the 16- and
    /// 64-byte boundaries.
    #[test]
    fn test_zeroize_u32s_covers_unaligned_ends_and_odd_lengths() {
        #[repr(align(16))]
        struct Aligned([u32; 40]);
        let lens = [0, 1, 2, 3, 4, 5, 7, 8, 12, 15, 16, 17, 20, 32];
        let mut buffer = Aligned([0; 40]);
        assert_clears_exactly(&mut buffer.0, 0xa5a5_a5a5, 0..4, &lens, zeroize_u32s);
    }

    #[test]
    fn test_zeroize_bytes_covers_unaligned_ends_and_odd_lengths() {
        let lens = [0, 1, 7, 8, 9, 15, 16, 17, 31, 40, 62];
        assert_clears_exactly(&mut [0u8; 71], 0xa5, 0..9, &lens, zeroize_bytes);
    }

    #[test]
    fn test_zeroize_i16s_covers_unaligned_ends_and_odd_lengths() {
        let lens = [0, 1, 7, 8, 9, 15, 16, 17, 34];
        assert_clears_exactly(&mut [0i16; 43], 0x5a5a, 0..9, &lens, zeroize_i16s);
    }

    /// `sodium_increment` vectors: little-endian, the carry propagates
    /// through every `0xff` byte, and the all-ones value wraps to zero.
    const INCREMENT_VECTORS: &[(&[u8], &[u8])] = &[
        (&[], &[]),
        (&[0], &[1]),
        (&[1], &[2]),
        (&[0xff], &[0]),
        (&[0xff, 0], &[0, 1]),
        (&[0x00, 0xff], &[0x01, 0xff]),
        (&[0xff, 0xff, 0x00], &[0, 0, 1]),
        (
            &[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0xff; 8],
        ),
        (&[0xff; 8], &[0; 8]),
        (&[0xff; 24], &[0; 24]),
    ];

    #[test]
    fn test_increment_bytes() {
        for (input, expected) in INCREMENT_VECTORS {
            let mut bytes = input.to_vec();
            increment_bytes(&mut bytes);
            assert_eq!(bytes.as_slice(), *expected, "increment of {input:02x?}");
        }

        let mut b = [0xff, 0];
        increment_bytes(&mut b);
        assert_eq!(b, [0, 1]);
        increment_bytes(&mut b);
        assert_eq!(b, [1, 1]);
        increment_bytes(&mut b);
        assert_eq!(b, [2, 1]);
    }

    #[test]
    fn test_xor_buf() {
        let mut a = [0];
        let b = [0];

        xor_buf(&mut a, &b);
        assert_eq!([0], a);

        let mut a = [1];
        let b = [0];

        xor_buf(&mut a, &b);
        assert_eq!([1], a);

        let mut a = [1, 1, 1];
        let b = [0];

        xor_buf(&mut a, &b);
        assert_eq!([1, 1, 1], a);

        let mut a = [1, 1, 1];
        let b = [0, 1, 1];

        xor_buf(&mut a, &b);
        assert_eq!([1, 0, 0], a);
    }

    #[test]
    fn test_pad16() {
        assert_eq!(pad16(0), 0);
        assert_eq!(pad16(1), 15);
        assert_eq!(pad16(2), 14);
        assert_eq!(pad16(15), 1);
        assert_eq!(pad16(16), 0);
        assert_eq!(pad16(17), 15);
        assert_eq!(pad16(32), 0);
        assert_eq!(pad16(33), 15);
    }

    #[cfg(dryoc_native_tests)]
    mod native_tests {
        use super::*;

        #[test]
        fn test_increment_bytes_matches_libsodium() {
            use libsodium_sys::sodium_increment as so_sodium_increment;

            use crate::utils::test_util::XorShift64;

            crate::native_test_util::init();

            fn assert_matches_libsodium(input: &[u8]) {
                let mut ours = input.to_vec();
                let mut theirs = input.to_vec();
                increment_bytes(&mut ours);
                // SAFETY: `theirs` is a valid, writable buffer of exactly
                // `theirs.len()` bytes for the duration of the call.
                unsafe { so_sodium_increment(theirs.as_mut_ptr(), theirs.len()) };
                assert_eq!(ours, theirs, "input {input:02x?}");
            }

            for (input, _) in INCREMENT_VECTORS {
                assert_matches_libsodium(input);
            }

            let mut rng = XorShift64::new(0x9e37_79b9_7f4a_7c15);
            for len in 0..=64 {
                let mut data = vec![0u8; len];
                for b in &mut data {
                    *b = rng.next_u64() as u8;
                }
                assert_matches_libsodium(&data);
                assert_matches_libsodium(&vec![0xff; len]);

                // Carry chain that stops at a non-`0xff` final byte.
                if let Some((last, head)) = data.split_last_mut() {
                    head.fill(0xff);
                    *last &= 0x7f;
                    assert_matches_libsodium(&data);
                }
            }
        }
    }
}

/// Helpers shared by the unit tests.
#[cfg(test)]
pub(crate) mod test_util {
    use crate::error::{Error, ErrorContext, LengthConstraint};
    use crate::test_prelude::*;
    use crate::types::StackByteArray;

    /// Bounds Miri runs and disables filesystem-backed failure persistence.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(crate) fn proptest_config(cases: u32) -> proptest::test_runner::Config {
        let mut config = proptest::test_runner::Config::with_cases(cases);
        if cfg!(miri) {
            config.cases = 8;
            config.failure_persistence = None;
        }
        config
    }

    /// Asserts that `result` is `Error::InvalidLength` for a slice of
    /// `actual` bytes where exactly `expected` were required, matching on the
    /// variant rather than its message.
    pub(crate) fn assert_exact_slice_length_error<T>(
        result: Result<T, Error>,
        actual: usize,
        expected: usize,
    ) {
        match result {
            Err(Error::InvalidLength {
                context,
                actual: got,
                constraint,
            }) => {
                assert_eq!(context, ErrorContext::Slice);
                assert_eq!(got, actual);
                assert_eq!(constraint, LengthConstraint::Exact(expected));
            }
            Err(other) => panic!("unexpected error {other:?}"),
            Ok(_) => panic!("length {actual} accepted where exactly {expected} is required"),
        }
    }

    /// Decodes a hexadecimal string into bytes, ignoring embedded ASCII spaces.
    pub(crate) fn hex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).expect("hex")
    }

    /// Decodes a hexadecimal string into an exact-length byte array.
    pub(crate) fn hex_array<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().expect("hex array length")
    }

    /// The two public keys whose X25519 shared secret is zero for every secret
    /// key: the points with `u = 0` and `u = 1`.
    pub(crate) fn low_order_public_keys() -> [StackByteArray<32>; 2] {
        let mut one = StackByteArray::default();
        one[0] = 1;
        [StackByteArray::default(), one]
    }

    /// NaCl `tests/box.c` vector, with the X25519 keys of RFC 7748 section 6.1.
    pub(crate) mod nacl_box {
        pub(crate) const ALICE_SK: &str =
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        pub(crate) const ALICE_PK: &str =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        pub(crate) const BOB_SK: &str =
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
        pub(crate) const BOB_PK: &str =
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        /// `beforenm(bobpk, alicesk)`, the `firstkey` of NaCl's
        /// `tests/secretbox.c`, whose nonce, message and output are the ones
        /// below.
        pub(crate) const SHARED_KEY: &str =
            "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389";
        #[cfg(feature = "alloc")]
        pub(crate) const NONCE: &str = "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37";
        /// 131 bytes.
        #[cfg(feature = "alloc")]
        pub(crate) const MESSAGE: &str = concat!(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffce5ecbaaf33bd751a",
            "1ac728d45e6c61296cdc3c01233561f41db66cce314adb310e3be8250c46f06dceea3a7fa1348057",
            "e2f6556ad6b1318a024a838f21af1fde048977eb48f59ffd4924ca1c60902e52f0a089bc76897040",
            "e082f937763848645e0705",
        );
        /// 147 bytes: `tag || ciphertext`.
        #[cfg(feature = "alloc")]
        pub(crate) const BOXED: &str = concat!(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce48332ea7164d96a4",
            "476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738",
            "b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de",
            "56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74e355a5",
        );
    }

    /// `len` bytes with no short period. Known answers depend on their values.
    pub(crate) fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Asserts that a hash with `block`-byte blocks gives `expected` for
    /// `message`: in one shot, in one update, in `block`-sized updates and, for
    /// up to two blocks, one byte at a time with empty updates in between.
    pub(crate) fn check_hash<S, const N: usize>(
        message: &[u8],
        expected: &[u8],
        block: usize,
        one_shot: impl Fn(&mut [u8; N], &[u8]),
        init: impl Fn() -> S,
        update: impl Fn(&mut S, &[u8]),
        finalize: impl Fn(S, &mut [u8; N]),
    ) {
        let len = message.len();
        let mut digest = [0u8; N];
        one_shot(&mut digest, message);
        assert_eq!(digest.as_slice(), expected, "one-shot, len {len}");

        let check = |label: &str, pieces: &mut dyn Iterator<Item = &[u8]>| {
            let mut state = init();
            for piece in pieces {
                update(&mut state, piece);
            }
            let mut digest = [0u8; N];
            finalize(state, &mut digest);
            assert_eq!(digest.as_slice(), expected, "{label}, len {len}");
        };
        check("one update", &mut core::iter::once(message));
        check("block updates", &mut message.chunks(block));
        if len <= 2 * block {
            let bytes = message.chunks(1).flat_map(|byte| [byte, b""]);
            check("byte updates", &mut core::iter::once(&b""[..]).chain(bytes));
        }
    }

    /// Deterministic xorshift64 generator for reproducible random test inputs.
    pub(crate) struct XorShift64(u64);

    impl XorShift64 {
        pub(crate) fn new(seed: u64) -> Self {
            Self(seed)
        }

        pub(crate) fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        /// Four successive outputs, little-endian, as 32 bytes.
        pub(crate) fn next_bytes32(&mut self) -> [u8; 32] {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_mut(8) {
                chunk.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            bytes
        }
    }
}
