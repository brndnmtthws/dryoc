//! BLAKE2b compression for x86-64, one `asm!` kernel per kind of CPU, chosen at
//! runtime by [`detect`] and used by the soft backend.
//!
//! Every step of `G` needs the result of the one before, so a kernel's speed is
//! the latency of that chain, which LLVM lengthens when it compiles the same
//! steps from intrinsics: it adds the message word last instead of first,
//! duplicates shuffles and splits the rotation by 16 in two. The kernels are
//! therefore whole `asm!` blocks, unrolled from one table of message word
//! indices ([`rounds!`]). They differ in where the sixteen state words
//! `a = v[0..4]`, `b = v[4..8]`, `c = v[8..12]`, `d = v[12..16]` live:
//!
//! - AVX2: each row is two `xmm` halves. For the diagonal step `a`, `c` and `d`
//!   move by one, three and two lanes, so `b`, the last word `G` finishes, can
//!   stay. In halves that is a one-cycle `vpalignr` for `a` and `c` and a
//!   change of names for `d`, where moving lanes across a `ymm` register would
//!   make AMD CPUs wait.
//! - AVX-512VL: each row is one `ymm` register. Masked broadcast loads assemble
//!   the message vectors without the shuffle port, which leaves it to the lane
//!   moves, and `vprorq` rotates by 63 in one step. The other rotations stay
//!   shuffles, which spread the work over more ports on Intel CPUs and are no
//!   slower on Zen 4.
//! - General registers, for CPUs without AVX2 and for AMD's Zen 5, where a
//!   vector addition or XOR takes two cycles but a scalar one takes one.
//!   Fifteen registers hold the block pointer and fourteen of the words. The
//!   other two, which are two words of `c` while the other two are in use, wait
//!   in `xmm` registers.
//!
//! The working state and the message words stay in registers, which Rust cannot
//! reliably wipe. Control flow and memory access are independent of the data.

use core::arch::asm;
use core::arch::x86_64::{
    __m128i, __m256i, _mm_loadu_si128, _mm_set_epi64x, _mm_storeu_si128, _mm_xor_si128,
    _mm256_broadcastsi128_si256, _mm256_setr_epi64x, _mm256_xor_si256,
};

use super::{BLOCKBYTES, IV};
use crate::x86_64::{Avx2, Avx512Vl, load_words, load128, store_words};

/// A kernel the running CPU has been verified to support: each vector variant
/// holds the token for the CPU features its kernel is compiled for, which is
/// what makes [`Kernel::compress`] safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kernel {
    /// AVX2, on `xmm` registers.
    Avx2(Avx2),
    /// AVX-512VL, on `ymm` registers.
    Avx512Vl(Avx512Vl),
    /// General registers.
    Scalar,
}

/// The best kernel for the running CPU.
#[inline]
pub(super) fn detect() -> Kernel {
    match Avx2::new() {
        Some(avx2) => match avx2.avx512vl() {
            Some(avx512vl) if avx512vl.slow_vector_arithmetic() => Kernel::Scalar,
            Some(avx512vl) => Kernel::Avx512Vl(avx512vl),
            None => Kernel::Avx2(avx2),
        },
        None => Kernel::Scalar,
    }
}

impl Kernel {
    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Kernel> {
        let mut kernels = alloc::vec![Kernel::Scalar];
        if let Some(avx2) = Avx2::new() {
            kernels.push(Kernel::Avx2(avx2));
            if let Some(avx512vl) = avx2.avx512vl() {
                kernels.push(Kernel::Avx512Vl(avx512vl));
            }
        }
        kernels
    }

    /// One BLAKE2b compression of `block` into the chaining state `h` with
    /// the byte counter `t` and finalization flags `f`.
    ///
    /// `t` and `f` are passed by value: a 16-byte load of a counter that was
    /// just stored as two words would have to wait for both stores.
    #[inline]
    pub(super) fn compress(
        self,
        h: &mut [u64; 8],
        t: [u64; 2],
        f: [u64; 2],
        block: &[u8; BLOCKBYTES],
    ) {
        match self {
            Kernel::Avx2(token) => compress_avx2(token, h, t, f, block),
            Kernel::Avx512Vl(token) => compress_avx512vl(token, h, t, f, block),
            Kernel::Scalar => compress_scalar(h, t, f, block),
        }
    }
}

/// The text of BLAKE2b's twelve rounds, each expanded by the macro `$round`
/// from its message word indices: two for each of the four `G` of the column
/// step, then two for each of the diagonal step.
macro_rules! rounds {
    ($round:ident) => {
        concat!(
            $round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
            $round!(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
            $round!(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
            $round!(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
            $round!(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
            $round!(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
            $round!(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
            $round!(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
            $round!(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
            $round!(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
            $round!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
            $round!(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        )
    };
}

/// Two independent `G` on general registers, interleaved. Each takes the names
/// of its `a`, `b` and `d` registers and its two message word indices; their
/// `c` are in `r15` and `rbx`. A message word is added as soon as `a` has been
/// used, so that it does not delay the next step.
macro_rules! g2_scalar {
    (
        $a0:literal
        $b0:literal
        $d0:literal
        $x0:literal
        $y0:literal,
        $a1:literal
        $b1:literal
        $d1:literal
        $x1:literal
        $y1:literal
    ) => {
        concat!(
            "add ",
            $a0,
            ", [rbp + 8*",
            $x0,
            "]\n",
            "add ",
            $a1,
            ", [rbp + 8*",
            $x1,
            "]\n",
            "add ",
            $a0,
            ", ",
            $b0,
            "\n",
            "add ",
            $a1,
            ", ",
            $b1,
            "\n",
            "xor ",
            $d0,
            ", ",
            $a0,
            "\n",
            "xor ",
            $d1,
            ", ",
            $a1,
            "\n",
            "add ",
            $a0,
            ", [rbp + 8*",
            $y0,
            "]\n",
            "add ",
            $a1,
            ", [rbp + 8*",
            $y1,
            "]\n",
            "ror ",
            $d0,
            ", 32\n",
            "ror ",
            $d1,
            ", 32\n",
            "add r15, ",
            $d0,
            "\n",
            "add rbx, ",
            $d1,
            "\n",
            "xor ",
            $b0,
            ", r15\n",
            "xor ",
            $b1,
            ", rbx\n",
            "ror ",
            $b0,
            ", 24\n",
            "ror ",
            $b1,
            ", 24\n",
            "add ",
            $a0,
            ", ",
            $b0,
            "\n",
            "add ",
            $a1,
            ", ",
            $b1,
            "\n",
            "xor ",
            $d0,
            ", ",
            $a0,
            "\n",
            "xor ",
            $d1,
            ", ",
            $a1,
            "\n",
            "ror ",
            $d0,
            ", 16\n",
            "ror ",
            $d1,
            ", 16\n",
            "add r15, ",
            $d0,
            "\n",
            "add rbx, ",
            $d1,
            "\n",
            "xor ",
            $b0,
            ", r15\n",
            "xor ",
            $b1,
            ", rbx\n",
            "ror ",
            $b0,
            ", 63\n",
            "ror ",
            $b1,
            ", 63\n",
        )
    };
}

/// One round on general registers: `a` in `rax`, `rcx`, `rdx`, `rsi`, `b` in
/// `rdi`, `r8`, `r9`, `r10`, `d` in `r11`, `r12`, `r13`, `r14`, and `c` in
/// `r15` and `rbx`, first `c[0]` and `c[1]`. Halfway through each step the
/// other two words of `c` take their place.
macro_rules! round_scalar {
    (
        $m0:literal, $m1:literal, $m2:literal, $m3:literal,
        $m4:literal, $m5:literal, $m6:literal, $m7:literal,
        $m8:literal, $m9:literal, $m10:literal, $m11:literal,
        $m12:literal, $m13:literal, $m14:literal, $m15:literal
    ) => {
        concat!(
            g2_scalar!("rax" "rdi" "r11" $m0 $m1, "rcx" "r8" "r12" $m2 $m3),
            "movq xmm0, r15\n",
            "movq xmm1, rbx\n",
            "movq r15, xmm2\n",
            "movq rbx, xmm3\n",
            g2_scalar!("rdx" "r9" "r13" $m4 $m5, "rsi" "r10" "r14" $m6 $m7),
            g2_scalar!("rax" "r8" "r14" $m8 $m9, "rcx" "r9" "r11" $m10 $m11),
            "movq xmm2, r15\n",
            "movq xmm3, rbx\n",
            "movq r15, xmm0\n",
            "movq rbx, xmm1\n",
            g2_scalar!("rdx" "r10" "r12" $m12 $m13, "rsi" "rdi" "r13" $m14 $m15),
        )
    };
}

/// One BLAKE2b compression of `block` into the chaining state `h` with the byte
/// counter `t` and finalization flags `f`, on general registers.
fn compress_scalar(h: &mut [u64; 8], t: [u64; 2], f: [u64; 2], block: &[u8; BLOCKBYTES]) {
    let [
        mut a0,
        mut a1,
        mut a2,
        mut a3,
        mut b0,
        mut b1,
        mut b2,
        mut b3,
    ] = *h;
    let mut c0 = f64::from_bits(IV[0]);
    let mut c1 = f64::from_bits(IV[1]);
    let mut c2 = f64::from_bits(IV[2]);
    let mut c3 = f64::from_bits(IV[3]);
    let mut d0 = IV[4] ^ t[0];
    let mut d1 = IV[5] ^ t[1];
    let mut d2 = IV[6] ^ f[0];
    let mut d3 = IV[7] ^ f[1];
    // SAFETY: the block only reads memory, eight bytes at a time at offsets
    // `0..=120` from the pointer to the 128-byte `block`. It uses no stack.
    // `rbx` and `rbp`, which cannot be operands, are restored from `xmm4` and
    // `xmm5` before it ends, and every other register it writes is an output.
    unsafe {
        asm!(
            "movq xmm4, rbx",
            "movq xmm5, rbp",
            "mov rbp, r15",
            "movq r15, xmm0",
            "movq rbx, xmm1",
            rounds!(round_scalar),
            "movq xmm0, r15",
            "movq xmm1, rbx",
            "movq rbx, xmm4",
            "movq rbp, xmm5",
            inout("rax") a0,
            inout("rcx") a1,
            inout("rdx") a2,
            inout("rsi") a3,
            inout("rdi") b0,
            inout("r8") b1,
            inout("r9") b2,
            inout("r10") b3,
            inout("r11") d0,
            inout("r12") d1,
            inout("r13") d2,
            inout("r14") d3,
            inout("r15") block.as_ptr() => _,
            inout("xmm0") c0,
            inout("xmm1") c1,
            inout("xmm2") c2,
            inout("xmm3") c3,
            out("xmm4") _,
            out("xmm5") _,
            options(pure, readonly, nostack),
        );
    }
    h[0] ^= a0 ^ c0.to_bits();
    h[1] ^= a1 ^ c1.to_bits();
    h[2] ^= a2 ^ c2.to_bits();
    h[3] ^= a3 ^ c3.to_bits();
    h[4] ^= b0 ^ d0;
    h[5] ^= b1 ^ d1;
    h[6] ^= b2 ^ d2;
    h[7] ^= b3 ^ d3;
}

/// The four `G` of a step on `xmm` halves, those of the low halves of `b`
/// interleaved with those of the high halves. Takes the names of the halves of
/// `d` that belong to the low and the high half of `b`, and the four `G`'s
/// message word indices.
macro_rules! g4_avx2 {
    (
        $d0:literal, $d1:literal,
        $x0:literal $y0:literal $x1:literal $y1:literal
        $x2:literal $y2:literal $x3:literal $y3:literal
    ) => {
        concat!(
            half_g4_avx2!(
                $d0, $d1, $x0 $x1 $x2 $x3,
                concat!("vpshufd ", $d0, ", ", $d0, ", 0xB1\n"),
                concat!("vpshufd ", $d1, ", ", $d1, ", 0xB1\n")
            ),
            "vpshufb {b0}, {b0}, {ror24}\n",
            "vpshufb {b1}, {b1}, {ror24}\n",
            half_g4_avx2!(
                $d0, $d1, $y0 $y1 $y2 $y3,
                concat!("vpshufb ", $d0, ", ", $d0, ", {ror16}\n"),
                concat!("vpshufb ", $d1, ", ", $d1, ", {ror16}\n")
            ),
            "vpaddq {t0}, {b0}, {b0}\n",
            "vpaddq {t1}, {b1}, {b1}\n",
            "vpsrlq {b0}, {b0}, 63\n",
            "vpsrlq {b1}, {b1}, 63\n",
            "vpxor {b0}, {b0}, {t0}\n",
            "vpxor {b1}, {b1}, {t1}\n",
        )
    };
}

/// Half of [`g4_avx2!`], up to the rotation of `b`: `a += m + b`, `d = (d ^ a)
/// >>> n` with the rotations `$ror0` and `$ror1`, `c += d`, `b ^= c`.
macro_rules! half_g4_avx2 {
    (
        $d0:literal,
        $d1:literal,
        $m0:literal
        $m1:literal
        $m2:literal
        $m3:literal,
        $ror0:expr,
        $ror1:expr
    ) => {
        concat!(
            "vmovq {t0}, [{m} + 8*",
            $m0,
            "]\n",
            "vmovq {t1}, [{m} + 8*",
            $m2,
            "]\n",
            "vmovhps {t0}, {t0}, [{m} + 8*",
            $m1,
            "]\n",
            "vmovhps {t1}, {t1}, [{m} + 8*",
            $m3,
            "]\n",
            "vpaddq {a0}, {a0}, {t0}\n",
            "vpaddq {a1}, {a1}, {t1}\n",
            "vpaddq {a0}, {a0}, {b0}\n",
            "vpaddq {a1}, {a1}, {b1}\n",
            "vpxor ",
            $d0,
            ", ",
            $d0,
            ", {a0}\n",
            "vpxor ",
            $d1,
            ", ",
            $d1,
            ", {a1}\n",
            $ror0,
            $ror1,
            "vpaddq {c0}, {c0}, ",
            $d0,
            "\n",
            "vpaddq {c1}, {c1}, ",
            $d1,
            "\n",
            "vpxor {b0}, {b0}, {c0}\n",
            "vpxor {b1}, {b1}, {c1}\n",
        )
    };
}

/// One round on `xmm` halves. In the diagonal step the columns are ordered by
/// `b`, which starts with the last diagonal.
macro_rules! round_avx2 {
    (
        $m0:literal, $m1:literal, $m2:literal, $m3:literal,
        $m4:literal, $m5:literal, $m6:literal, $m7:literal,
        $m8:literal, $m9:literal, $m10:literal, $m11:literal,
        $m12:literal, $m13:literal, $m14:literal, $m15:literal
    ) => {
        concat!(
            g4_avx2!("{d0}", "{d1}", $m0 $m1 $m2 $m3 $m4 $m5 $m6 $m7),
            // `a` one lane up, `c` one lane down, `d` two lanes.
            "vpalignr {t0}, {a0}, {a1}, 8\n",
            "vpalignr {a1}, {a1}, {a0}, 8\n",
            "vmovdqa {a0}, {t0}\n",
            "vpalignr {t0}, {c1}, {c0}, 8\n",
            "vpalignr {c1}, {c0}, {c1}, 8\n",
            "vmovdqa {c0}, {t0}\n",
            g4_avx2!("{d1}", "{d0}", $m14 $m15 $m8 $m9 $m10 $m11 $m12 $m13),
            // And back.
            "vpalignr {t0}, {a1}, {a0}, 8\n",
            "vpalignr {a1}, {a0}, {a1}, 8\n",
            "vmovdqa {a0}, {t0}\n",
            "vpalignr {t0}, {c0}, {c1}, 8\n",
            "vpalignr {c1}, {c1}, {c0}, 8\n",
            "vmovdqa {c0}, {t0}\n",
        )
    };
}

/// Loads two words as a vector.
#[inline(always)]
fn load_pair(words: &[u64; 2]) -> __m128i {
    // SAFETY: `words` is a valid reference to exactly 16 readable bytes;
    // `_mm_loadu_si128` has no alignment requirement.
    unsafe { _mm_loadu_si128(words.as_ptr().cast()) }
}

/// Stores a vector as two words.
#[inline(always)]
fn store_pair(words: &mut [u64; 2], v: __m128i) {
    // SAFETY: `words` is a valid exclusive reference to exactly 16 writable
    // bytes; `_mm_storeu_si128` has no alignment requirement.
    unsafe { _mm_storeu_si128(words.as_mut_ptr().cast(), v) }
}

/// Byte permutation rotating both words of a vector right by 24 bits.
const ROR24: [u8; 16] = [3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10];
/// Byte permutation rotating both words of a vector right by 16 bits.
const ROR16: [u8; 16] = [2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9];

/// [`compress_scalar`] on `xmm` registers.
#[target_feature(enable = "avx2")]
fn compress_avx2_unchecked(h: &mut [u64; 8], t: [u64; 2], f: [u64; 2], block: &[u8; BLOCKBYTES]) {
    const IV_PAIRS: [[u64; 2]; 4] = [
        [IV[0], IV[1]],
        [IV[2], IV[3]],
        [IV[4], IV[5]],
        [IV[6], IV[7]],
    ];
    let [h0, h1, h2, h3] = h.as_chunks_mut::<2>().0 else {
        unreachable!("h is eight words");
    };
    let mut a0 = load_pair(h0);
    let mut a1 = load_pair(h1);
    let mut b0 = load_pair(h2);
    let mut b1 = load_pair(h3);
    let mut c0 = load_pair(&IV_PAIRS[0]);
    let mut c1 = load_pair(&IV_PAIRS[1]);
    let mut d0 = _mm_xor_si128(
        load_pair(&IV_PAIRS[2]),
        _mm_set_epi64x(t[1] as i64, t[0] as i64),
    );
    let mut d1 = _mm_xor_si128(
        load_pair(&IV_PAIRS[3]),
        _mm_set_epi64x(f[1] as i64, f[0] as i64),
    );
    // SAFETY: the block only reads memory, eight bytes at a time at offsets
    // `0..=120` from the pointer to the 128-byte `block`. It uses no stack and
    // leaves the flags alone, and every register it writes is an output. The
    // enclosing function enables AVX2.
    unsafe {
        asm!(
            rounds!(round_avx2),
            m = in(reg) block.as_ptr(),
            a0 = inout(xmm_reg) a0,
            a1 = inout(xmm_reg) a1,
            b0 = inout(xmm_reg) b0,
            b1 = inout(xmm_reg) b1,
            c0 = inout(xmm_reg) c0,
            c1 = inout(xmm_reg) c1,
            d0 = inout(xmm_reg) d0,
            d1 = inout(xmm_reg) d1,
            t0 = out(xmm_reg) _,
            t1 = out(xmm_reg) _,
            ror24 = in(xmm_reg) load128(&ROR24),
            ror16 = in(xmm_reg) load128(&ROR16),
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    store_pair(h0, _mm_xor_si128(load_pair(h0), _mm_xor_si128(a0, c0)));
    store_pair(h1, _mm_xor_si128(load_pair(h1), _mm_xor_si128(a1, c1)));
    store_pair(h2, _mm_xor_si128(load_pair(h2), _mm_xor_si128(b0, d0)));
    store_pair(h3, _mm_xor_si128(load_pair(h3), _mm_xor_si128(b1, d1)));
}

/// [`compress_avx2_unchecked`], safe to call with the token for `avx2`.
#[inline(always)]
fn compress_avx2(_: Avx2, h: &mut [u64; 8], t: [u64; 2], f: [u64; 2], block: &[u8; BLOCKBYTES]) {
    // SAFETY: the token exists only after detection of `avx2`, the feature the
    // kernel is compiled for.
    unsafe { compress_avx2_unchecked(h, t, f, block) }
}

/// The four `G` of a step on `ymm` rows, with their message word indices.
macro_rules! g4_avx512vl {
    (
        $x0:literal $y0:literal $x1:literal $y1:literal
        $x2:literal $y2:literal $x3:literal $y3:literal
    ) => {
        concat!(
            half_g4_avx512vl!($x0 $x1 $x2 $x3, "vpshufd {d}, {d}, 0xB1\n"),
            "vpshufb {b}, {b}, {ror24}\n",
            half_g4_avx512vl!($y0 $y1 $y2 $y3, "vpshufb {d}, {d}, {ror16}\n"),
            "vprorq {b}, {b}, 63\n",
        )
    };
}

/// Half of [`g4_avx512vl!`], up to the rotation of `b`: `a += m + b`,
/// `d = (d ^ a) >>> n` with the rotation `$ror`, `c += d`, `b ^= c`.
macro_rules! half_g4_avx512vl {
    ($m0:literal $m1:literal $m2:literal $m3:literal, $ror:literal) => {
        concat!(
            "vmovq {t:x}, [{m} + 8*",
            $m0,
            "]\n",
            "vpbroadcastq {t} {{k1}}, [{m} + 8*",
            $m1,
            "]\n",
            "vpbroadcastq {t} {{k2}}, [{m} + 8*",
            $m2,
            "]\n",
            "vpbroadcastq {t} {{k3}}, [{m} + 8*",
            $m3,
            "]\n",
            "vpaddq {a}, {a}, {t}\n",
            "vpaddq {a}, {a}, {b}\n",
            "vpxor {d}, {d}, {a}\n",
            $ror,
            "vpaddq {c}, {c}, {d}\n",
            "vpxor {b}, {b}, {c}\n",
        )
    };
}

/// One round on `ymm` rows. In the diagonal step the columns are ordered by
/// `b`, which starts with the last diagonal.
macro_rules! round_avx512vl {
    (
        $m0:literal, $m1:literal, $m2:literal, $m3:literal,
        $m4:literal, $m5:literal, $m6:literal, $m7:literal,
        $m8:literal, $m9:literal, $m10:literal, $m11:literal,
        $m12:literal, $m13:literal, $m14:literal, $m15:literal
    ) => {
        concat!(
            g4_avx512vl!($m0 $m1 $m2 $m3 $m4 $m5 $m6 $m7),
            // `a` one lane up, `c` one lane down, `d` two lanes.
            "vpermq {a}, {a}, 0x93\n",
            "vpermq {c}, {c}, 0x39\n",
            "vperm2i128 {d}, {d}, {d}, 1\n",
            g4_avx512vl!($m14 $m15 $m8 $m9 $m10 $m11 $m12 $m13),
            // And back.
            "vpermq {a}, {a}, 0x39\n",
            "vpermq {c}, {c}, 0x93\n",
            "vperm2i128 {d}, {d}, {d}, 1\n",
        )
    };
}

/// [`compress_scalar`] on `ymm` registers.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn compress_avx512vl_unchecked(
    h: &mut [u64; 8],
    t: [u64; 2],
    f: [u64; 2],
    block: &[u8; BLOCKBYTES],
) {
    const IV_LO: [u64; 4] = [IV[0], IV[1], IV[2], IV[3]];
    const IV_HI: [u64; 4] = [IV[4], IV[5], IV[6], IV[7]];
    let [h_lo, h_hi] = h.as_chunks_mut::<4>().0 else {
        unreachable!("h is eight words");
    };
    let mut a: __m256i = load_words(h_lo);
    let mut b = load_words(h_hi);
    let mut c = load_words(&IV_LO);
    let mut d = _mm256_xor_si256(
        load_words(&IV_HI),
        _mm256_setr_epi64x(t[0] as i64, t[1] as i64, f[0] as i64, f[1] as i64),
    );
    // SAFETY: the block only reads memory, eight bytes at a time at offsets
    // `0..=120` from the pointer to the 128-byte `block`. It uses no stack and
    // leaves the flags alone, and every register it writes is an output. The
    // enclosing function enables AVX2, AVX-512F and AVX-512VL.
    unsafe {
        asm!(
            rounds!(round_avx512vl),
            m = in(reg) block.as_ptr(),
            a = inout(ymm_reg) a,
            b = inout(ymm_reg) b,
            c = inout(ymm_reg) c,
            d = inout(ymm_reg) d,
            t = out(ymm_reg) _,
            ror24 = in(ymm_reg) _mm256_broadcastsi128_si256(load128(&ROR24)),
            ror16 = in(ymm_reg) _mm256_broadcastsi128_si256(load128(&ROR16)),
            in("k1") 0b0010u8,
            in("k2") 0b0100u8,
            in("k3") 0b1000u8,
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    store_words(
        h_lo,
        _mm256_xor_si256(load_words(h_lo), _mm256_xor_si256(a, c)),
    );
    store_words(
        h_hi,
        _mm256_xor_si256(load_words(h_hi), _mm256_xor_si256(b, d)),
    );
}

/// [`compress_avx512vl_unchecked`], safe to call with the token for
/// `avx2,avx512f,avx512vl`.
#[inline(always)]
fn compress_avx512vl(
    _: Avx512Vl,
    h: &mut [u64; 8],
    t: [u64; 2],
    f: [u64; 2],
    block: &[u8; BLOCKBYTES],
) {
    // SAFETY: the token exists only after detection of
    // `avx2,avx512f,avx512vl`, the features the kernel is compiled for.
    unsafe { compress_avx512vl_unchecked(h, t, f, block) }
}
