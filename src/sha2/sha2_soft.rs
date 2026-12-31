//! Portable SHA-256 and SHA-512 compression (FIPS 180-4, §§6.2 and 6.4).
//! The hardware kernels use the same round constants.
//!
//! WebAssembly and LoongArch64 have no kernels of their own: vectorizing the
//! message schedule with `simd128` gained nothing in V8, and a hand-written
//! LoongArch64 loop runs more instructions per block than this code does.

/// Fractional parts of the cube roots of the first 80 primes (§4.2.3).
pub(crate) const K64: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-256 uses the high 32 bits of the first 64 constants (§4.2.2).
pub(crate) const K32: [u32; 64] = {
    let mut k = [0; 64];
    let mut i = 0;
    while i < k.len() {
        k[i] = (K64[i] >> 32) as u32;
        i += 1;
    }
    k
};

// Keep the schedule indices constant so the compiler can keep words in
// registers. One group spans exactly one turn of the 16-word schedule.
macro_rules! unroll16 {
    ($i:ident, $body:block) => {
        unroll16!($i, $body, 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    };
    ($i:ident, $body:block, $($n:literal)*) => {
        $({
            const $i: usize = $n;
            $body
        })*
    };
}

// Only the word type, round constants and the four sigma functions differ.
// The message schedule can hold HMAC key material; reuse and wipe it once per
// call. The working words a..h live in registers and compiler spill slots,
// which Rust cannot reliably wipe. All indices depend only on the round.
macro_rules! compression {
    (
        $name:ident,
        $inline_name:ident,
        $word:ty,
        $k:ident,
        $wipe:ident,
        $big0:expr,
        $big1:expr,
        $small0:expr,
        $small1:expr
    ) => {
        /// Compresses `blocks` into `state`.
        pub(crate) fn $name(state: &mut [$word; 8], blocks: &[[u8; 16 * size_of::<$word>()]]) {
            $inline_name(state, blocks);
        }

        /// The body, for callers that enable target features.
        #[inline(always)]
        pub(crate) fn $inline_name(
            state: &mut [$word; 8],
            blocks: &[[u8; 16 * size_of::<$word>()]],
        ) {
            if blocks.is_empty() {
                return;
            }
            let mut w = [0; 16];
            for block in blocks {
                let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
                macro_rules! round {
                    ($wk: expr) => {{
                        let ch = (e & f) ^ (!e & g);
                        let maj = (a & b) ^ (a & c) ^ (b & c);
                        let t1 = h.wrapping_add($big1(e)).wrapping_add(ch).wrapping_add($wk);
                        let t2 = $big0(a).wrapping_add(maj);
                        h = g;
                        g = f;
                        f = e;
                        e = d.wrapping_add(t1);
                        d = c;
                        c = b;
                        b = a;
                        a = t1.wrapping_add(t2);
                    }};
                }
                let words = block.as_chunks::<{ size_of::<$word>() }>().0;
                unroll16!(I, {
                    w[I] = <$word>::from_be_bytes(words[I]);
                    round!(w[I].wrapping_add($k[I]));
                });
                for constants in &$k.as_chunks::<16>().0[1..] {
                    // W[t] replaces W[t-16] after its last use.
                    unroll16!(I, {
                        w[I] = w[I]
                            .wrapping_add($small0(w[(I + 1) % 16]))
                            .wrapping_add(w[(I + 9) % 16])
                            .wrapping_add($small1(w[(I + 14) % 16]));
                        round!(w[I].wrapping_add(constants[I]));
                    });
                }
                state[0] = state[0].wrapping_add(a);
                state[1] = state[1].wrapping_add(b);
                state[2] = state[2].wrapping_add(c);
                state[3] = state[3].wrapping_add(d);
                state[4] = state[4].wrapping_add(e);
                state[5] = state[5].wrapping_add(f);
                state[6] = state[6].wrapping_add(g);
                state[7] = state[7].wrapping_add(h);
            }
            crate::utils::$wipe(&mut w);
        }
    };
}

compression!(
    compress256,
    compress256_inline,
    u32,
    K32,
    zeroize_u32s,
    |x: u32| x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22),
    |x: u32| x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25),
    |x: u32| x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3),
    |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
);
compression!(
    compress512,
    compress512_inline,
    u64,
    K64,
    zeroize_u64s,
    |x: u64| x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39),
    |x: u64| x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41),
    |x: u64| x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7),
    |x: u64| x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
);

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    // Exercise the fallback directly even on CPUs with both SHA extensions.
    #[test]
    fn portable_compression_matches_rustcrypto() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut s32 = core::array::from_fn(|_| next() as u32);
        let mut s64 = core::array::from_fn(|_| next());
        let mut expected32 = s32;
        let mut expected64 = s64;
        let input: [u8; 17 * 128] = core::array::from_fn(|_| next() as u8);
        for n in 0..=17 {
            let blocks = &input.as_chunks::<64>().0[..n];
            compress256(&mut s32, blocks);
            sha2::block_api::compress256(&mut expected32, blocks);
            assert_eq!(s32, expected32, "SHA-256, {n} blocks");
            let blocks = &input.as_chunks::<128>().0[..n];
            compress512(&mut s64, blocks);
            sha2::block_api::compress512(&mut expected64, blocks);
            assert_eq!(s64, expected64, "SHA-512, {n} blocks");
        }
    }
}
