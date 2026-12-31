//! ML-KEM-768 (FIPS 203) key encapsulation.
//!
//! [`keypair`], [`encapsulate`] and [`decapsulate`] are FIPS 203's
//! `ML-KEM.KeyGen_internal`, `ML-KEM.Encaps_internal` and
//! `ML-KEM.Decaps_internal` with libsodium's byte formats: the 64-byte seed
//! is `d || z`, the secret key is the expanded FIPS 203 decapsulation key
//! `dk_pke || ek || H(ek) || z`, and encapsulation rejects an encapsulation
//! key whose coefficients are not reduced modulo `q` (FIPS 203 section
//! 7.2). Like libsodium, decapsulation does not check `H(ek)`.
//!
//! Polynomials are 256 signed 16-bit coefficients modulo `q = 3329`. The
//! operations on them go through [`Arith`], which picks a vector backend at
//! runtime when the CPU has one (NEON, AVX2 with an AVX-512 rejection
//! sampler), or at compile time on WebAssembly builds with `simd128` enabled.
//! A backend has kernels for the operations worth having them, at least the
//! NTTs and the NTT-domain multiply-add; the others run the portable code
//! here and in `mlkem_soft.rs`. Every backend gives the encodings of the
//! portable code; the coefficients in between may be other representatives of
//! the same residues. Secret-dependent code has no secret-dependent branches
//! or memory indices: compression uses multiplications instead of division,
//! and the decapsulation comparison and key selection are constant-time.
//! Rejection sampling branches on and indexes by its candidates, which come
//! from the public matrix seed.
//!
//! Hashes that do not depend on each other share multi-state permutations:
//! the matrix's and the noise's streams with each other, and the hash of the
//! encapsulation key and the implicit-rejection key as their companions (see
//! [`Companion`]). Where a permutation takes four or more states, key
//! generation samples the matrix row by row, so that the hash of the rows
//! already encoded can ride along with the next.
//!
//! Zeroization: secret polynomials, seeds and hash outputs live in
//! `WideZeroizing` buffers or are wiped explicitly, and the helpers work in
//! place on them through references. At opt-level `z`, `s` or `2` several
//! helpers are out of line (the [`Arith`] methods and backend kernels,
//! the portable functions they call, `g`), which adds no copy: they get only
//! `&`/`&mut` to that storage or public data. `sample_ntt` and `rej_uniform`
//! see only public data, and the `array::map` calls left in `cbd2` map
//! references, not secret values.

use crate::constant_time::ct_eq_u64;
use crate::constants::{
    CRYPTO_KEM_MLKEM768_CIPHERTEXTBYTES, CRYPTO_KEM_MLKEM768_ENCSEEDBYTES,
    CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES, CRYPTO_KEM_MLKEM768_SECRETKEYBYTES,
    CRYPTO_KEM_MLKEM768_SEEDBYTES, CRYPTO_KEM_MLKEM768_SHAREDSECRETBYTES,
};
use crate::error::{Error, ErrorContext};
use crate::keccak::{
    Chain, Companion, DOMAIN_SHA3, DOMAIN_SHAKE, InTurn, ParSponge, RATE_128, RATE_256, RATE_512,
    ROUNDS_FULL, Sponge, batch_lanes, hash,
};
use crate::utils::{WideZeroizing, zeroize_bytes};

#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
mod mlkem_neon;
mod mlkem_soft;
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod mlkem_wasm32;
#[cfg(target_arch = "x86_64")]
mod mlkem_x86_64;

/// Coefficients per polynomial.
pub(crate) const N: usize = 256;
/// The modulus.
pub(crate) const Q: i16 = 3329;
/// Module rank for ML-KEM-768.
const K: usize = 3;
/// Bytes of one polynomial encoded with 12 bits per coefficient.
const POLYBYTES: usize = 384;
/// Bytes of the vector `u` compressed to 10 bits per coefficient.
const POLYVEC_COMPRESSEDBYTES: usize = K * 320;

pub(crate) const PUBLICKEYBYTES: usize = CRYPTO_KEM_MLKEM768_PUBLICKEYBYTES;
pub(crate) const SECRETKEYBYTES: usize = CRYPTO_KEM_MLKEM768_SECRETKEYBYTES;
pub(crate) const CIPHERTEXTBYTES: usize = CRYPTO_KEM_MLKEM768_CIPHERTEXTBYTES;
pub(crate) const SHAREDSECRETBYTES: usize = CRYPTO_KEM_MLKEM768_SHAREDSECRETBYTES;
pub(crate) const SEEDBYTES: usize = CRYPTO_KEM_MLKEM768_SEEDBYTES;
pub(crate) const ENCSEEDBYTES: usize = CRYPTO_KEM_MLKEM768_ENCSEEDBYTES;

const _: () = {
    assert!(PUBLICKEYBYTES == K * POLYBYTES + 32);
    assert!(SECRETKEYBYTES == 2 * K * POLYBYTES + 3 * 32);
    assert!(CIPHERTEXTBYTES == POLYVEC_COMPRESSEDBYTES + 128);
};

/// One polynomial, in natural or NTT order.
pub(crate) type Poly = [i16; N];
type PolyVec = [Poly; K];

/// The polynomial arithmetic backend, chosen once per KEM operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arith {
    /// The portable code in `mlkem_soft.rs`.
    Soft,
    /// The NEON kernels in `mlkem_neon.rs`.
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    Neon(mlkem_neon::Kernel),
    /// The runtime-detected AVX2 kernels in `mlkem_x86_64.rs`.
    #[cfg(target_arch = "x86_64")]
    X86_64(mlkem_x86_64::Kernel),
    /// The `simd128` kernels in `mlkem_wasm32.rs`.
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    Wasm32(mlkem_wasm32::Kernel),
}

impl Arith {
    /// The fastest backend the running CPU supports.
    #[inline]
    pub(crate) fn detect() -> Self {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if let Some(kernel) = mlkem_neon::detect() {
            return Self::Neon(kernel);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(kernel) = mlkem_x86_64::detect() {
            return Self::X86_64(kernel);
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if let Some(kernel) = mlkem_wasm32::detect() {
            return Self::Wasm32(kernel);
        }
        Self::Soft
    }

    /// Every backend the running CPU supports, portable first.
    #[cfg(test)]
    pub(crate) fn all() -> alloc::vec::Vec<Self> {
        let all = core::iter::once(Self::Soft);
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        let all = all.chain(mlkem_neon::Kernel::all().into_iter().map(Self::Neon));
        #[cfg(target_arch = "x86_64")]
        let all = all.chain(mlkem_x86_64::Kernel::all().into_iter().map(Self::X86_64));
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        let all = all.chain(mlkem_wasm32::Kernel::all().into_iter().map(Self::Wasm32));
        all.collect()
    }

    #[inline]
    fn ntt(self, r: &mut Poly) {
        match self {
            Self::Soft => mlkem_soft::ntt(r),
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.ntt(r),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.ntt(r),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            Self::Wasm32(kernel) => kernel.ntt(r),
        }
    }

    #[inline]
    fn invntt_tomont(self, r: &mut Poly) {
        match self {
            Self::Soft => mlkem_soft::invntt_tomont(r),
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.invntt_tomont(r),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.invntt_tomont(r),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            Self::Wasm32(kernel) => kernel.invntt_tomont(r),
        }
    }

    #[inline]
    fn basemul_acc(self, r: &mut Poly, a: &PolyVec, b: &PolyVec) {
        match self {
            Self::Soft => mlkem_soft::basemul_acc(r, a, b),
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.basemul_acc(r, a, b),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.basemul_rows([r], [a], b),
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            Self::Wasm32(kernel) => kernel.basemul_acc(r, a, b),
        }
    }

    /// `basemul_acc(r[i], a[i], b)` for every row `i`; the NEON and x86-64
    /// kernels form `b`'s share of the products once for all rows.
    #[inline]
    fn basemul_rows<const R: usize>(self, r: [&mut Poly; R], a: [&PolyVec; R], b: &PolyVec) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.basemul_rows(r, a, b),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.basemul_rows(r, a, b),
            #[allow(unreachable_patterns)]
            _ => {
                for (r, a) in r.into_iter().zip(a) {
                    self.basemul_acc(r, a, b);
                }
            }
        }
    }

    // The operations below run the portable code on backends without a
    // kernel for them.

    /// [`poly_add_assign`] of each of `addends`, then [`poly_reduce`], in one
    /// pass.
    #[inline]
    fn add_reduce<const M: usize>(self, r: &mut Poly, addends: [&Poly; M]) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.add_reduce(r, addends),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.add_reduce(r, addends),
            #[allow(unreachable_patterns)]
            _ => {
                for a in addends {
                    poly_add_assign(r, a);
                }
                poly_reduce(r);
            }
        }
    }

    /// [`poly_tomont`], [`poly_add_assign`] of `a`, then [`poly_reduce`], in
    /// one pass.
    #[inline]
    fn tomont_add_reduce(self, r: &mut Poly, a: &Poly) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.tomont_add_reduce(r, a),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.tomont_add_reduce(r, a),
            #[allow(unreachable_patterns)]
            _ => {
                poly_tomont(r);
                poly_add_assign(r, a);
                poly_reduce(r);
            }
        }
    }

    /// [`poly_reduce`].
    #[inline]
    fn reduce(self, r: &mut Poly) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.reduce(r),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.reduce(r),
            #[allow(unreachable_patterns)]
            _ => poly_reduce(r),
        }
    }

    /// [`cbd2_poly`].
    #[inline]
    fn cbd2(self, r: &mut Poly, bytes: &[u8; 128]) {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.cbd2(r, bytes),
            _ => cbd2_poly(r, bytes),
        }
    }

    /// [`encode12`].
    #[inline]
    fn encode12(self, bytes: &mut [u8; POLYBYTES], a: &Poly) {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.encode12(bytes, a),
            _ => encode12(bytes, a),
        }
    }

    /// [`decode12`].
    #[inline]
    fn decode12(self, r: &mut Poly, bytes: &[u8; POLYBYTES]) -> bool {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.decode12(r, bytes),
            _ => decode12(r, bytes),
        }
    }

    /// [`compress_u`].
    #[inline]
    fn compress_u(self, bytes: &mut [u8; POLYVEC_COMPRESSEDBYTES], u: &PolyVec) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => {
                kernel.compress10(bytes.as_chunks_mut().0, u.as_flattened().as_chunks().0);
            }
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => {
                kernel.compress10(bytes.as_chunks_mut().0, u.as_flattened().as_chunks().0);
            }
            #[allow(unreachable_patterns)]
            _ => compress_u(bytes, u),
        }
    }

    /// [`decompress_u`].
    #[inline]
    fn decompress_u(self, u: &mut PolyVec, bytes: &[u8; POLYVEC_COMPRESSEDBYTES]) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => {
                kernel.decompress10(u.as_flattened_mut().as_chunks_mut().0, bytes);
            }
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => {
                kernel.decompress10(u.as_flattened_mut().as_chunks_mut().0, bytes.as_chunks().0);
            }
            #[allow(unreachable_patterns)]
            _ => decompress_u(u, bytes),
        }
    }

    /// [`compress_v`].
    #[inline]
    fn compress_v(self, bytes: &mut [u8; 128], v: &Poly) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.compress4(bytes, v),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.compress4(bytes, v),
            #[allow(unreachable_patterns)]
            _ => compress_v(bytes, v),
        }
    }

    /// [`decompress_v`].
    #[inline]
    fn decompress_v(self, v: &mut Poly, bytes: &[u8; 128]) {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.decompress4(v, bytes),
            _ => decompress_v(v, bytes),
        }
    }

    /// [`poly_from_msg`].
    #[inline]
    fn poly_from_msg(self, r: &mut Poly, m: &[u8; 32]) {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.poly_from_msg(r, m),
            _ => poly_from_msg(r, m),
        }
    }

    /// [`poly_to_msg`].
    #[inline]
    fn poly_to_msg(self, m: &mut [u8; 32], a: &Poly) {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.poly_to_msg(m, a),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.poly_to_msg(m, a),
            #[allow(unreachable_patterns)]
            _ => poly_to_msg(m, a),
        }
    }

    fn encode12_vec(self, bytes: &mut [u8], v: &PolyVec) {
        for (bytes, p) in bytes.as_chunks_mut().0.iter_mut().zip(v) {
            self.encode12(bytes, p);
        }
    }

    fn decode12_vec(self, v: &mut PolyVec, bytes: &[u8]) -> bool {
        let mut valid = true;
        for (p, bytes) in v.iter_mut().zip(bytes.as_chunks().0) {
            valid &= self.decode12(p, bytes);
        }
        valid
    }

    fn ntt_vec(self, v: &mut PolyVec) {
        for p in v {
            self.ntt(p);
        }
    }

    /// [`rej_uniform`], with the bulk of `bytes` sampled by the vector
    /// backend where it has a kernel for it.
    #[inline]
    fn rej_uniform(self, poly: &mut Poly, filled: &mut usize, bytes: &[u8]) {
        let used = match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
            Self::Neon(kernel) => kernel.rej_uniform(poly, filled, bytes),
            #[cfg(target_arch = "x86_64")]
            Self::X86_64(kernel) => kernel.rej_uniform(poly, filled, bytes),
            #[allow(unreachable_patterns)]
            _ => 0,
        };
        rej_uniform(poly, filled, &bytes[used..]);
    }
}

/// Maps a Barrett-reduced coefficient in `[0, q]` to `[0, q)`.
#[inline(always)]
fn canonical(x: i16) -> u16 {
    let x = x - Q;
    (x + ((x >> 15) & Q)) as u16
}

fn poly_reduce(r: &mut Poly) {
    for c in r {
        *c = mlkem_soft::barrett_reduce(*c);
    }
}

fn poly_add_assign(r: &mut Poly, a: &Poly) {
    for (r, a) in r.iter_mut().zip(a) {
        *r = r.wrapping_add(*a);
    }
}

/// Multiplies by `R` (enters the Montgomery domain).
fn poly_tomont(r: &mut Poly) {
    for c in r {
        *c = mlkem_soft::fqmul(*c, mlkem_soft::R2);
    }
}

/// SHA3-512 of the concatenated `parts` (FIPS 203 `G`), written as its two
/// 32-byte halves into the caller's (zeroizing) buffer.
fn g(output: &mut [[u8; 32]; 2], parts: &[&[u8]]) {
    hash::<RATE_512>(output.as_flattened_mut(), DOMAIN_SHA3, parts);
}

/// SHAKE128 blocks squeezed for every matrix entry before sampling starts:
/// 504 bytes give 336 candidates, of which 256 are accepted in all but a
/// small fraction of entries.
const MATRIX_BLOCKS: usize = 3;

/// Entry `m` moves the 16-bit lanes whose bit is set in `m` to the front,
/// in order; the remaining bytes select zero (out of range for `tbl`, top bit
/// set for `pshufb`).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little", not(miri))
))]
static REJ_COMPRESS: [[u8; 16]; 256] = {
    let mut table = [[0xff; 16]; 256];
    let mut m = 0;
    while m < 256 {
        let (mut lane, mut k) = (0, 0);
        while lane < 8 {
            if m >> lane & 1 == 1 {
                table[m][2 * k] = 2 * lane as u8;
                table[m][2 * k + 1] = 2 * lane as u8 + 1;
                k += 1;
            }
            lane += 1;
        }
        m += 1;
    }
    table
};

/// Accepted candidates per acceptance mask of [`REJ_COMPRESS`].
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little", not(miri))
))]
static REJ_COUNT: [u8; 256] = {
    let mut table = [0; 256];
    let mut m = 0;
    while m < 256 {
        table[m] = (m as u8).count_ones() as u8;
        m += 1;
    }
    table
};

/// Appends the coefficients below `q` among the 12-bit candidates in
/// `bytes` to `poly[*filled..]` (FIPS 203 `SampleNTT`'s rejection step).
/// The matrix seed is public, so the data-dependent loop leaks nothing
/// secret. Every candidate is stored at the next free slot and the slot
/// advances only when it is accepted, so the one in five rejections is not
/// a mispredicted branch; a rejected value is overwritten by the next
/// candidate, and the only branch is the rarely taken full-polynomial exit.
fn rej_uniform(poly: &mut Poly, filled: &mut usize, bytes: &[u8]) {
    let mut n = *filled;
    'fill: for bytes in bytes.as_chunks::<3>().0 {
        let d1 = u16::from(bytes[0]) | (u16::from(bytes[1] & 0x0f) << 8);
        let d2 = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);
        for d in [d1, d2] {
            let Some(slot) = poly.get_mut(n) else {
                break 'fill;
            };
            *slot = d as i16;
            n += usize::from(d < Q as u16);
        }
    }
    *filled = n;
}

/// The matrix `A` in the NTT domain, or its transpose; `companion` as in
/// [`sample_ntt`].
fn gen_matrix(
    arith: Arith,
    rho: &[u8],
    transposed: bool,
    companion: Option<&mut (dyn Companion + '_)>,
) -> [PolyVec; K] {
    let entries: [(usize, usize); K * K] = core::array::from_fn(|n| {
        let (i, j) = (n / K, n % K);
        if transposed { (j, i) } else { (i, j) }
    });
    let mut a = [[[0i16; N]; K]; K];
    let polys = a.as_flattened_mut().try_into().expect("K * K polynomials");
    sample_ntt(arith, polys, rho, entries, companion);
    a
}

/// Samples `L` entries `(i, j)` of the matrix `A`, `SampleNTT(rho || j ||
/// i)`. The `L` SHAKE128 streams are squeezed together, then one more block
/// at a time for the entries that still need coefficients. `companion`'s
/// permutations take slots in the streams' multi-state calls (see
/// [`Companion`]).
fn sample_ntt<const L: usize>(
    arith: Arith,
    polys: &mut [Poly; L],
    rho: &[u8],
    entries: [(usize, usize); L],
    mut companion: Option<&mut (dyn Companion + '_)>,
) {
    let indices = entries.map(|(i, j)| [j as u8, i as u8]);
    let mut xof = ParSponge::<RATE_128, ROUNDS_FULL, L>::new();
    xof.absorb([rho; L]);
    xof.absorb(indices.each_ref().map(|x| &x[..]));
    xof.pad_with(DOMAIN_SHAKE, companion.as_deref_mut());

    let mut filled = [0; L];
    let mut blocks = [[0u8; RATE_128]; L];
    for _ in 0..MATRIX_BLOCKS {
        xof.squeeze_blocks(&mut blocks, companion.as_deref_mut());
        for ((poly, filled), block) in polys.iter_mut().zip(&mut filled).zip(&blocks) {
            arith.rej_uniform(poly, filled, block);
        }
    }
    while filled.iter().any(|&f| f < N) {
        let mut outputs = blocks.each_mut().map(|b| &mut b[..]);
        for (output, &filled) in outputs.iter_mut().zip(&filled) {
            if filled == N {
                *output = &mut [];
            }
        }
        xof.squeeze_with(outputs, companion.as_deref_mut());
        for ((poly, filled), block) in polys.iter_mut().zip(&mut filled).zip(&blocks) {
            arith.rej_uniform(poly, filled, block);
        }
    }
}

/// Samples `M` polynomials with coefficients from the centered binomial
/// distribution with `eta = 2`, polynomial `i` from `PRF(seed, nonces[i])`
/// = SHAKE256 of `seed || nonces[i]` (FIPS 203 `SamplePolyCBD`), with the
/// `M` streams computed together (with `companion` as in [`gen_matrix`]).
/// ML-KEM-768 uses `eta = 2` for all three noise vectors.
fn cbd2<const M: usize>(
    arith: Arith,
    polys: &mut [Poly; M],
    seed: &[u8; 32],
    nonces: [u8; M],
    companion: Option<&mut (dyn Companion + '_)>,
) {
    let mut prf = ParSponge::<RATE_256, ROUNDS_FULL, M>::new();
    prf.absorb([&seed[..]; M]);
    prf.absorb(nonces.each_ref().map(core::slice::from_ref));
    prf.pad_with(DOMAIN_SHAKE, companion);
    let mut buf = WideZeroizing::new([[0u8; 64 * 2]; M]);
    prf.squeeze(buf.each_mut().map(|b| &mut b[..]));

    for (poly, buf) in polys.iter_mut().zip(buf.iter()) {
        arith.cbd2(poly, buf);
    }
}

/// `SamplePolyCBD_2` of one PRF output: byte `k` gives coefficients `2k`
/// (low nibble) and `2k + 1` (high nibble). LLVM vectorizes the loop
/// (`usubl`, `st2`).
fn cbd2_poly(poly: &mut Poly, bytes: &[u8; 64 * 2]) {
    for (pair, &byte) in poly.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        let d = (byte & 0x55) + ((byte >> 1) & 0x55);
        let lo = i16::from(d & 3) - i16::from((d >> 2) & 3);
        let hi = i16::from((d >> 4) & 3) - i16::from(d >> 6);
        *pair = [lo, hi];
    }
}

/// `ByteEncode_12` of a Barrett-reduced polynomial.
fn encode12(r: &mut [u8; POLYBYTES], a: &Poly) {
    for (bytes, pair) in r
        .as_chunks_mut::<3>()
        .0
        .iter_mut()
        .zip(a.as_chunks::<2>().0)
    {
        let t0 = canonical(pair[0]);
        let t1 = canonical(pair[1]);
        *bytes = [t0 as u8, ((t0 >> 8) | (t1 << 4)) as u8, (t1 >> 4) as u8];
    }
}

/// `ByteDecode_12` without the reduction modulo `q`: coefficients are in
/// `[0, 4096)`. Returns whether every coefficient was already below `q`
/// (the FIPS 203 encapsulation-key modulus check). Only public keys are
/// checked, so the flag need not be computed in constant time; it is
/// anyway, as the same code decodes secret keys.
fn decode12(a: &mut Poly, bytes: &[u8; POLYBYTES]) -> bool {
    let mut above = 0u16;
    for (pair, b) in a
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(bytes.as_chunks::<3>().0)
    {
        let t0 = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
        let t1 = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
        // The top bit of `q - 1 - t` is set exactly when `t >= q`.
        above |= (Q as u16 - 1).wrapping_sub(t0) | (Q as u16 - 1).wrapping_sub(t1);
        *pair = [t0 as i16, t1 as i16];
    }
    above >> 15 == 0
}

/// `Compress_10` of one coefficient, rounding by multiplication with `2^32
/// / q` rather than division.
#[inline(always)]
fn compress10(x: i16) -> u16 {
    let d = ((u64::from(canonical(x)) << 10) + 1665) * 1_290_167;
    ((d >> 32) & 0x3ff) as u16
}

/// `Compress_10` then `ByteEncode_10` of `u` (FIPS 203 section 4.2.1).
///
/// Spelled out: `array::map` with a closure copies the (secret, in
/// decapsulation's re-encryption) coefficients into an iterator, and at
/// opt-level `z` and `s` its `try_map` is out of line, which puts that copy
/// in memory.
fn compress_u(r: &mut [u8; POLYVEC_COMPRESSEDBYTES], u: &PolyVec) {
    let mut out = r.as_chunks_mut::<5>().0.iter_mut();
    for p in u {
        for c in p.as_chunks::<4>().0 {
            let t = [
                compress10(c[0]),
                compress10(c[1]),
                compress10(c[2]),
                compress10(c[3]),
            ];
            *out.next().expect("sized buffer") = [
                t[0] as u8,
                ((t[0] >> 8) | (t[1] << 2)) as u8,
                ((t[1] >> 6) | (t[2] << 4)) as u8,
                ((t[2] >> 4) | (t[3] << 6)) as u8,
                (t[3] >> 2) as u8,
            ];
        }
    }
}

/// `ByteDecode_10` then `Decompress_10`: coefficients in `[0, q)`.
///
/// The `array::map` calls are out of line at opt-level `z`, which adds no
/// secret copy: only the public ciphertext is decompressed.
fn decompress_u(u: &mut PolyVec, bytes: &[u8; POLYVEC_COMPRESSEDBYTES]) {
    let mut chunks = bytes.as_chunks::<5>().0.iter();
    for p in u {
        for c in p.as_chunks_mut::<4>().0 {
            decompress10(c, chunks.next().expect("sized buffer"));
        }
    }
}

/// Four coefficients of [`decompress_u`] from five bytes.
#[inline(always)]
fn decompress10(c: &mut [i16; 4], b: &[u8; 5]) {
    let b = b.map(u32::from);
    let t = [
        b[0] | (b[1] << 8),
        (b[1] >> 2) | (b[2] << 6),
        (b[2] >> 4) | (b[3] << 4),
        (b[3] >> 6) | (b[4] << 2),
    ];
    *c = t.map(|t| (((t & 0x3ff) * Q as u32 + 512) >> 10) as i16);
}

/// `Compress_4` of one coefficient.
#[inline(always)]
fn compress4(x: i16) -> u8 {
    let d = ((u32::from(canonical(x)) << 4) + 1665).wrapping_mul(80635);
    (d >> 28) as u8 & 0x0f
}

/// `Compress_4` then `ByteEncode_4` of `v`, spelled out like
/// [`compress_u`].
fn compress_v(r: &mut [u8; 128], v: &Poly) {
    for (byte, pair) in r.iter_mut().zip(v.as_chunks::<2>().0) {
        *byte = compress4(pair[0]) | (compress4(pair[1]) << 4);
    }
}

/// `ByteDecode_4` then `Decompress_4`.
fn decompress_v(v: &mut Poly, bytes: &[u8; 128]) {
    for (pair, &byte) in v.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        let nibble = |t: u8| ((u32::from(t) * Q as u32 + 8) >> 4) as i16;
        *pair = [nibble(byte & 0x0f), nibble(byte >> 4)];
    }
}

/// `Decompress_1(ByteDecode_1(m))`: each bit becomes `0` or `(q + 1) / 2`.
fn poly_from_msg(r: &mut Poly, m: &[u8; 32]) {
    for (coeffs, &byte) in r.as_chunks_mut::<8>().0.iter_mut().zip(m) {
        for (j, c) in coeffs.iter_mut().enumerate() {
            let mask = -(i16::from((byte >> j) & 1));
            *c = mask & ((Q + 1) / 2);
        }
    }
}

/// `ByteEncode_1(Compress_1(a))`.
fn poly_to_msg(m: &mut [u8; 32], a: &Poly) {
    for (byte, coeffs) in m.iter_mut().zip(a.as_chunks::<8>().0) {
        *byte = 0;
        for (j, &x) in coeffs.iter().enumerate() {
            let t = ((u32::from(canonical(x)) << 1) + 1665).wrapping_mul(80635) >> 28;
            *byte |= ((t & 1) as u8) << j;
        }
    }
}

/// A decoded encapsulation key: `t_hat` and the matrix seed `rho`.
struct PublicKey<'a> {
    t_hat: PolyVec,
    rho: &'a [u8],
}

impl<'a> PublicKey<'a> {
    /// Decodes `ek`, returning `None` if the modulus check fails.
    fn decode(arith: Arith, ek: &'a [u8; PUBLICKEYBYTES]) -> Option<Self> {
        let (t_bytes, rho) = ek.split_at(K * POLYBYTES);
        let mut t_hat = [[0; N]; K];
        arith
            .decode12_vec(&mut t_hat, t_bytes)
            .then_some(Self { t_hat, rho })
    }

    /// K-PKE.Encrypt of `m` with randomness `coins`, given the transposed
    /// matrix `at` from [`gen_matrix`]; `companion` as in [`cbd2`].
    fn encrypt(
        &self,
        arith: Arith,
        at: &[PolyVec; K],
        ct: &mut [u8; CIPHERTEXTBYTES],
        m: &[u8; 32],
        coins: &[u8; 32],
        companion: Option<&mut (dyn Companion + '_)>,
    ) {
        // `y`, `e1` and `e2` use nonces `0..2K + 1`, then comes `mu`.
        let mut polys = WideZeroizing::new([[0i16; N]; 2 * K + 2]);
        let (noise, mu) = polys.split_at_mut(2 * K + 1);
        let noise: &mut [Poly; 2 * K + 1] = noise.try_into().expect("2K + 1 polynomials");
        cbd2(
            arith,
            noise,
            coins,
            core::array::from_fn(|i| i as u8),
            companion,
        );
        arith.poly_from_msg(&mut mu[0], m);
        let (y, rest) = noise
            .split_first_chunk_mut::<K>()
            .expect("K + K + 1 polynomials");
        let (e1, e2) = rest.split_at(K);
        arith.ntt_vec(y);

        let mut u = WideZeroizing::new([[0i16; N]; K]);
        let mut v = WideZeroizing::new([0i16; N]);
        let [u0, u1, u2] = &mut *u;
        arith.basemul_rows(
            [u0, u1, u2, &mut *v],
            [&at[0], &at[1], &at[2], &self.t_hat],
            y,
        );
        for ui in u.iter_mut() {
            arith.invntt_tomont(ui);
        }
        arith.invntt_tomont(&mut v);

        for (ui, e1i) in u.iter_mut().zip(e1.iter()) {
            arith.add_reduce(ui, [e1i]);
        }
        arith.add_reduce(&mut v, [&e2[0], &mu[0]]);

        let (ct_u, ct_v) = ct
            .split_first_chunk_mut::<POLYVEC_COMPRESSEDBYTES>()
            .expect("sized ciphertext");
        arith.compress_u(ct_u, &u);
        arith.compress_v(ct_v.try_into().expect("sized ciphertext"), &v);
    }
}

/// K-PKE.KeyGen from `d` (FIPS 203 `K-PKE.KeyGen`): writes the noise `s_hat
/// || e_hat` (NTT domain) to `noise`, `t_hat` (reduced) to `t_hat` and `ek =
/// ByteEncode_12(t_hat) || rho` to `ek`, and returns the matrix `A` (not
/// transposed) and the SHA3-256 sponge for `H(ek)`, which has absorbed the
/// returned number of bytes of `ek`.
///
/// `companion` is a hash of the caller's whose permutations may ride along
/// with the sampling (see [`Companion`]).
#[inline(always)]
fn pke_keygen(
    arith: Arith,
    d: &[u8],
    noise: &mut [Poly; 2 * K],
    t_hat: &mut PolyVec,
    ek: &mut [u8; PUBLICKEYBYTES],
    mut companion: Option<&mut (dyn Companion + '_)>,
) -> ([PolyVec; K], Sponge<RATE_256, ROUNDS_FULL>, usize) {
    let mut rho_sigma = WideZeroizing::new([[0u8; 32]; 2]);
    g(&mut rho_sigma, &[d, &[K as u8]]);
    let [rho, sigma] = &*rho_sigma;

    // `s` and `e` use nonces `0..2K`.
    let nonces = core::array::from_fn(|i| i as u8);
    cbd2(arith, noise, sigma, nonces, companion.as_deref_mut());
    let [s, e]: &mut [PolyVec; 2] = noise
        .as_chunks_mut::<K>()
        .0
        .try_into()
        .expect("two vectors");
    arith.ntt_vec(s);
    arith.ntt_vec(e);

    let (t_bytes, ek_rho) = ek.split_at_mut(K * POLYBYTES);
    ek_rho.copy_from_slice(rho);
    let mut hash = Sponge::new();
    if batch_lanes() < 4 {
        let a = gen_matrix(arith, rho, false, companion);
        let [t0, t1, t2] = &mut *t_hat;
        arith.basemul_rows([t0, t1, t2], [&a[0], &a[1], &a[2]], s);
        for (t, e) in t_hat.iter_mut().zip(e.iter()) {
            arith.tomont_add_reduce(t, e);
        }
        arith.encode12_vec(t_bytes, t_hat);
        return (a, hash, 0);
    }
    // One row's `K` streams leave a slot of a four-state permutation free,
    // so the matrix is sampled row by row and each finished row of `ek`
    // absorbed alongside the next.
    let mut a = [[[0i16; N]; K]; K];
    for (i, (a, t)) in a.iter_mut().zip(t_hat.iter_mut()).enumerate() {
        let entries = core::array::from_fn(|j| (i, j));
        let (done, rest) = t_bytes.split_at_mut(i * POLYBYTES);
        let mut sample = |companion: Option<&mut (dyn Companion + '_)>| {
            sample_ntt(arith, a, rho, entries, companion);
        };
        match (done.last_chunk::<POLYBYTES>(), companion.as_deref_mut()) {
            (None, companion) => sample(companion),
            (Some(row), None) => hash.absorb_alongside(row, |row| sample(Some(row))),
            (Some(row), Some(companion)) => hash.absorb_alongside(row, |row| {
                sample(Some(&mut InTurn(row, companion)));
            }),
        }
        arith.basemul_rows([t], [a], s);
        arith.tomont_add_reduce(t, &e[i]);
        let row = rest.first_chunk_mut().expect("a row of `ek`");
        arith.encode12(row, t);
    }
    (a, hash, (K - 1) * POLYBYTES)
}

/// `ML-KEM.KeyGen_internal(d, z)` for `seed = d || z`.
pub(crate) fn keypair(
    arith: Arith,
    pk: &mut [u8; PUBLICKEYBYTES],
    sk: &mut [u8; SECRETKEYBYTES],
    seed: &[u8; SEEDBYTES],
) {
    let (d, z) = seed.split_at(32);
    let mut noise = WideZeroizing::new([[0i16; N]; 2 * K]);
    let mut t_hat = [[0i16; N]; K];
    let (_, mut pk_hash, absorbed) = pke_keygen(arith, d, &mut noise, &mut t_hat, pk, None);

    let (sk_s, rest) = sk.split_at_mut(K * POLYBYTES);
    let (sk_pk, rest) = rest.split_at_mut(PUBLICKEYBYTES);
    let (sk_h, sk_z) = rest.split_at_mut(32);
    let s: &PolyVec = noise.first_chunk::<K>().expect("K polynomials");
    arith.encode12_vec(sk_s, s);
    sk_pk.copy_from_slice(pk);
    pk_hash.absorb(&pk[absorbed..]);
    pk_hash.pad(DOMAIN_SHA3);
    pk_hash.squeeze(sk_h);
    sk_z.copy_from_slice(z);
}

/// `ML-KEM.Encaps_internal(ek, m)`, with the FIPS 203 encapsulation-key
/// check.
///
/// # Errors
///
/// Returns [`Error::InvalidKey`] if `pk` encodes a coefficient that is not
/// reduced modulo `q`.
pub(crate) fn encapsulate(
    arith: Arith,
    ct: &mut [u8; CIPHERTEXTBYTES],
    ss: &mut [u8; SHAREDSECRETBYTES],
    pk: &[u8; PUBLICKEYBYTES],
    m: &[u8; ENCSEEDBYTES],
) -> Result<(), Error> {
    let key = PublicKey::decode(arith, pk).ok_or(Error::invalid_key(ErrorContext::PublicKey))?;
    // `H(ek)` is needed before the coins, the matrix only needs `rho`: the
    // hash's permutations ride along with the matrix's streams, spread over
    // its `MATRIX_BLOCKS` steps over all nine.
    let pk_parts = [&pk[..]];
    let mut pk_hash = Chain::<RATE_256>::new(DOMAIN_SHA3, &pk_parts, MATRIX_BLOCKS);
    let at = gen_matrix(arith, key.rho, true, Some(&mut pk_hash));
    let mut h = [0u8; 32];
    pk_hash.finish(&mut h);
    let mut k_r = WideZeroizing::new([[0u8; 32]; 2]);
    g(&mut k_r, &[m, &h]);
    let [k, r] = &*k_r;
    key.encrypt(arith, &at, ct, m, r, None);
    ss.copy_from_slice(k);
    Ok(())
}

/// The implicit-rejection key `J(z || c)` of [`decaps_with`]: still to be
/// finished (its remaining permutations riding along with the
/// re-encryption's noise sampling), or already computed into the caller's
/// wiped buffer.
enum Rejection<'a, 'b> {
    Pending(&'a mut Chain<'b, RATE_256>),
    Ready(&'a [u8; SHAREDSECRETBYTES]),
}

/// The Fujisaki-Okamoto part of `ML-KEM.Decaps_internal` shared by
/// [`decapsulate`] and [`decapsulate_seed`]: K-PKE.Decrypt with `s_hat`
/// (reduced), re-encryption under `key` with the transposed matrix `at`,
/// and the constant-time choice between `K` and the implicit-rejection key
/// `rejection`.
#[allow(clippy::too_many_arguments)]
fn decaps_with(
    arith: Arith,
    ss: &mut [u8; SHAREDSECRETBYTES],
    ct: &[u8; CIPHERTEXTBYTES],
    s_hat: &PolyVec,
    key: &PublicKey<'_>,
    at: &[PolyVec; K],
    pk_hash: &[u8],
    rejection: Rejection<'_, '_>,
) {
    // K-PKE.Decrypt.
    let mut polys = WideZeroizing::new([[0i16; N]; K + 2]);
    let (u, rest) = polys
        .split_first_chunk_mut::<K>()
        .expect("K + 2 polynomials");
    let [v, w]: &mut [Poly; 2] = rest.try_into().expect("two polynomials");
    let (ct_u, ct_v) = ct
        .split_first_chunk::<POLYVEC_COMPRESSEDBYTES>()
        .expect("sized ciphertext");
    arith.decompress_u(u, ct_u);
    arith.decompress_v(v, ct_v.try_into().expect("sized ciphertext"));
    arith.ntt_vec(u);
    arith.basemul_acc(w, s_hat, u);
    arith.invntt_tomont(w);
    for (v, w) in v.iter_mut().zip(w.iter_mut()) {
        *w = v.wrapping_sub(*w);
    }
    arith.reduce(w);
    let mut m = WideZeroizing::new([0u8; 32]);
    arith.poly_to_msg(&mut m, w);

    let mut k_r = WideZeroizing::new([[0u8; 32]; 2]);
    g(&mut k_r, &[&m[..], pk_hash]);
    let [k, r] = &*k_r;
    let mut ct_prime = [0u8; CIPHERTEXTBYTES];
    let mut finished = WideZeroizing::new([0u8; SHAREDSECRETBYTES]);
    let reject: &[u8; SHAREDSECRETBYTES] = match rejection {
        Rejection::Pending(chain) => {
            key.encrypt(arith, at, &mut ct_prime, &m, r, Some(&mut *chain));
            chain.finish(&mut *finished);
            &finished
        }
        Rejection::Ready(reject) => {
            key.encrypt(arith, at, &mut ct_prime, &m, r, None);
            reject
        }
    };
    let matches = ct_eq_ciphertext(ct, &ct_prime) as u8;
    for ((out, &k), &reject) in ss.iter_mut().zip(k).zip(reject.iter()) {
        *out = reject ^ (matches & (reject ^ k));
    }
    zeroize_bytes(&mut ct_prime);
}

/// `ML-KEM.Decaps_internal(dk, c)`. A ciphertext that does not re-encrypt
/// to itself yields the implicit-rejection key `J(z || c)`; the choice is
/// made without branching on secret data.
pub(crate) fn decapsulate(
    arith: Arith,
    ss: &mut [u8; SHAREDSECRETBYTES],
    ct: &[u8; CIPHERTEXTBYTES],
    sk: &[u8; SECRETKEYBYTES],
) {
    let (sk_s, rest) = sk.split_at(K * POLYBYTES);
    let (pk, rest) = rest.split_at(PUBLICKEYBYTES);
    let (pk_hash, z) = rest.split_at(32);

    let mut s_hat = WideZeroizing::new([[0i16; N]; K]);
    arith.decode12_vec(&mut s_hat, sk_s);
    // Re-encrypt under the embedded key; it was checked when stored, and
    // libsodium does not re-check it here, so neither do we.
    let mut t_hat = [[0; N]; K];
    arith.decode12_vec(&mut t_hat, &pk[..K * POLYBYTES]);
    let key = PublicKey {
        t_hat,
        rho: &pk[K * POLYBYTES..],
    };
    // `J(z || c)` depends on nothing computed here: its permutations ride
    // along with the streams of the matrix's `MATRIX_BLOCKS` steps over all
    // nine and of the noise sampling's step over all seven, spread over
    // those steps.
    let rejection_parts = [z, &ct[..]];
    let mut rejection = Chain::<RATE_256>::new(DOMAIN_SHAKE, &rejection_parts, MATRIX_BLOCKS + 1);
    let at = gen_matrix(arith, key.rho, true, Some(&mut rejection));
    decaps_with(
        arith,
        ss,
        ct,
        &s_hat,
        &key,
        &at,
        pk_hash,
        Rejection::Pending(&mut rejection),
    );
}

/// [`decapsulate`] under the key pair [`keypair`] derives from `seed`,
/// without encoding the decapsulation key: the key generation's matrix `A`,
/// transposed, serves the re-encryption, so the matrix is sampled once
/// instead of twice, and `s_hat` and `t_hat` are used as computed rather
/// than encoded and decoded. The result is exactly `decapsulate` of
/// `keypair(seed)`'s secret key: every value is the same modulo `q`, and
/// the outputs are canonical encodings of those values.
pub(crate) fn decapsulate_seed(
    arith: Arith,
    ss: &mut [u8; SHAREDSECRETBYTES],
    ct: &[u8; CIPHERTEXTBYTES],
    seed: &[u8; SEEDBYTES],
) {
    let (d, z) = seed.split_at(32);
    let mut noise = WideZeroizing::new([[0i16; N]; 2 * K]);
    let mut t_hat = [[0i16; N]; K];
    let mut pk = [0u8; PUBLICKEYBYTES];
    // `J(z || c)` rides along with the sampling where that leaves slots
    // free, then with the rest of `H(ek)`.
    let rejection_parts = [z, &ct[..]];
    let mut rejection = Chain::<RATE_256>::new(DOMAIN_SHAKE, &rejection_parts, usize::MAX);
    let companion = (batch_lanes() >= 4).then_some(&mut rejection as &mut dyn Companion);
    let (a, pk_hash, absorbed) = pke_keygen(arith, d, &mut noise, &mut t_hat, &mut pk, companion);
    let mut h = [0u8; 32];
    let mut reject = WideZeroizing::new([0u8; SHAREDSECRETBYTES]);
    Chain::resume(pk_hash, DOMAIN_SHA3, &[&pk[absorbed..]], 0)
        .finish_alongside(&mut h, &mut rejection);
    rejection.finish(&mut *reject);

    // Decryption takes `s_hat` reduced, as decoding would give it.
    let s_hat: &mut PolyVec = noise.first_chunk_mut::<K>().expect("K polynomials");
    for p in s_hat.iter_mut() {
        arith.reduce(p);
    }
    let at: [PolyVec; K] = core::array::from_fn(|i| core::array::from_fn(|j| a[j][i]));
    let key = PublicKey {
        t_hat,
        rho: &pk[K * POLYBYTES..],
    };
    decaps_with(
        arith,
        ss,
        ct,
        s_hat,
        &key,
        &at,
        &h,
        Rejection::Ready(&reject),
    );
}

/// All ones when `a == b` and zero otherwise, in constant time: the XORs of
/// the 136 eight-byte words are ORed together without a branch before the one
/// test of the total.
fn ct_eq_ciphertext(a: &[u8; CIPHERTEXTBYTES], b: &[u8; CIPHERTEXTBYTES]) -> u64 {
    let (a, b) = (a.as_chunks::<8>().0, b.as_chunks::<8>().0);
    let diff = a.iter().zip(b).fold(0u64, |diff, (x, y)| {
        diff | (u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y))
    });
    ct_eq_u64(diff, 0)
}

#[cfg(test)]
mod tests;
