//! SHA-256 and SHA-512 compression with AVX and BMI: the message schedule of
//! the next sixteen rounds is computed in 128-bit vectors beside the scalar
//! rounds. SHA-256 only needs this on CPUs without the SHA extensions.
//!
//! The rounds are `asm!`. They are bound by the integer ALUs, which the
//! vectors leave free, only while all eight state words, the round's three
//! temporaries and `b ^ c` stay in registers, and LLVM spills some of them
//! when it compiles the same operations. Scheduling two blocks at once in
//! 256-bit vectors gained at most 6% and needed a path of its own.
//!
//! Zeroization: `wk`, the scheduled words with their round constants, is
//! memory the `asm!` reads and writes, and the words are key material under
//! HMAC, so it is wiped once per call. The state and schedule vectors live in
//! registers and compiler spill slots, which Rust cannot reliably wipe.
//! Control flow and memory access depend only on the number of blocks.

use core::arch::asm;
use core::arch::x86_64::{
    _mm_add_epi32, _mm_add_epi64, _mm_set_epi32, _mm_set_epi64x, _mm_setr_epi8, _mm_shuffle_epi8,
};

use super::sha2_soft::{K32, K64};
use crate::utils::zeroize_bytes;
use crate::x86_64::{Avx2, Bmi, load128, store128};

/// One round as `asm!` text, in four parts with the vector instructions
/// `$s1` to `$s4` after them:
///
/// - `h += wk + ch(e, f, g)`, as the sum of its disjoint halves, and `h +=
///   S1(e)`;
/// - `d += h`;
/// - `h += maj(a, b, c) + S0(a)`, with `maj = ((a ^ b) & (b ^ c)) ^ b`: `$bc`
///   holds `b ^ c` on entry, and `$ab` is left holding `a ^ b`, which is the
///   next round's.
///
/// The caller renames the state words from round to round instead of moving
/// them. `$m` is the operand-size modifier, and the rotations are those of
/// `S1` and `S0`.
macro_rules! round {
    (
        $m:literal, $size:literal, $r1:literal $r2:literal $r3:literal,
        $q1:literal $q2:literal $q3:literal, $wk:expr,
        $a:literal $b:literal $c:literal $d:literal $e:literal $f:literal $g:literal $h:literal,
        $bc:literal $ab:literal, $s1:expr, $s2:expr, $s3:expr, $s4:expr
    ) => {
        concat!(
            "add {", $h, $m, "}, ", $size, " ptr [{wk} + ", $wk, "]\n",
            "andn {", $ab, $m, "}, {", $e, $m, "}, {", $g, $m, "}\n",
            "rorx {u", $m, "}, {", $e, $m, "}, ", $r1, "\n",
            "rorx {v", $m, "}, {", $e, $m, "}, ", $r2, "\n",
            "add {", $h, $m, "}, {", $ab, $m, "}\n",
            "mov {", $ab, $m, "}, {", $e, $m, "}\n",
            $s1,
            "xor {u", $m, "}, {v", $m, "}\n",
            "and {", $ab, $m, "}, {", $f, $m, "}\n",
            "rorx {v", $m, "}, {", $e, $m, "}, ", $r3, "\n",
            "add {", $h, $m, "}, {", $ab, $m, "}\n",
            "xor {u", $m, "}, {v", $m, "}\n",
            "mov {", $ab, $m, "}, {", $a, $m, "}\n",
            $s2,
            "rorx {v", $m, "}, {", $a, $m, "}, ", $q1, "\n",
            "add {", $h, $m, "}, {u", $m, "}\n",
            "rorx {u", $m, "}, {", $a, $m, "}, ", $q2, "\n",
            "xor {", $ab, $m, "}, {", $b, $m, "}\n",
            "add {", $d, $m, "}, {", $h, $m, "}\n",
            "xor {u", $m, "}, {v", $m, "}\n",
            $s3,
            "and {", $bc, $m, "}, {", $ab, $m, "}\n",
            "rorx {v", $m, "}, {", $a, $m, "}, ", $q3, "\n",
            "xor {", $bc, $m, "}, {", $b, $m, "}\n",
            "xor {u", $m, "}, {v", $m, "}\n",
            "add {", $h, $m, "}, {", $bc, $m, "}\n",
            "add {", $h, $m, "}, {u", $m, "}\n",
            $s4,
        )
    };
}

/// A SHA-256 [`round!`].
macro_rules! round32 {
    ($($args:tt)*) => {
        round!(":e", "dword", 6 11 25, 2 13 22, $($args)*)
    };
}

/// A SHA-512 [`round!`].
macro_rules! round64 {
    ($($args:tt)*) => {
        round!(":r", "qword", 14 18 41, 28 34 39, $($args)*)
    };
}

/// Four SHA-256 rounds on `wk[4 * $i..]`, which the words sixteen rounds later
/// replace: `$w0` holds the words of these rounds and `$w1` to `$w3` the
/// twelve that follow, and `w[t] = w[t - 16] + s0(w[t - 15]) + w[t - 7] +
/// s1(w[t - 2])`. `s1` takes two steps, as the last two words need the first
/// two. A word doubled in a 64-bit lane turns `s1`'s rotations into 64-bit
/// shifts, and the shuffles by `lo` and `hi` gather the halves that count.
macro_rules! scheduled_rounds4 {
    (
        $i:literal,
        $a:literal $b:literal $c:literal $d:literal $e:literal $f:literal $g:literal $h:literal,
        $w0:literal $w1:literal $w2:literal $w3:literal
    ) => {
        concat!(
            round32!(concat!("16*", $i), $a $b $c $d $e $f $g $h, "p" "q",
                concat!(
                    "vpalignr {x0}, {", $w1, "}, {", $w0, "}, 4\n",
                    "vpalignr {x3}, {", $w3, "}, {", $w2, "}, 4\n",
                ),
                concat!(
                    "vpsrld {x1}, {x0}, 7\n",
                    "vpaddd {", $w0, "}, {", $w0, "}, {x3}\n",
                ),
                concat!(
                    "vpslld {x2}, {x0}, 25\n",
                    "vpsrld {x3}, {x0}, 3\n",
                ),
                concat!(
                    "vpxor {x1}, {x1}, {x2}\n",
                    "vpsrld {x2}, {x0}, 18\n",
                )),
            round32!(concat!("16*", $i, "+4"), $h $a $b $c $d $e $f $g, "q" "p",
                concat!(
                    "vpslld {x0}, {x0}, 14\n",
                    "vpxor {x1}, {x1}, {x3}\n",
                ),
                concat!(
                    "vpxor {x2}, {x2}, {x0}\n",
                    "vpshufd {x0}, {", $w3, "}, 0xfa\n",
                ),
                concat!(
                    "vpxor {x3}, {x1}, {x2}\n",
                    "vpaddd {", $w0, "}, {", $w0, "}, {x3}\n",
                ),
                concat!(
                    "vpsrlq {x1}, {x0}, 17\n",
                    "vpsrlq {x2}, {x0}, 19\n",
                )),
            round32!(concat!("16*", $i, "+8"), $g $h $a $b $c $d $e $f, "p" "q",
                concat!(
                    "vpsrld {x0}, {x0}, 10\n",
                    "vpxor {x1}, {x1}, {x2}\n",
                ),
                concat!(
                    "vpxor {x0}, {x0}, {x1}\n",
                    "vpshufb {x0}, {x0}, {lo}\n",
                ),
                concat!(
                    "vpaddd {", $w0, "}, {", $w0, "}, {x0}\n",
                    "vpshufd {x0}, {", $w0, "}, 0x50\n",
                ),
                concat!(
                    "vpsrlq {x1}, {x0}, 17\n",
                    "vpsrlq {x2}, {x0}, 19\n",
                )),
            round32!(concat!("16*", $i, "+12"), $f $g $h $a $b $c $d $e, "q" "p",
                concat!(
                    "vpsrld {x0}, {x0}, 10\n",
                    "vpxor {x1}, {x1}, {x2}\n",
                ),
                concat!(
                    "vpxor {x0}, {x0}, {x1}\n",
                    "vpshufb {x0}, {x0}, {hi}\n",
                ),
                concat!("vpaddd {", $w0, "}, {", $w0, "}, {x0}\n"),
                concat!(
                    "vpaddd {x0}, {", $w0, "}, xmmword ptr [{k} + 16*", $i, "]\n",
                    "vmovdqa xmmword ptr [{wk} + 16*", $i, "], {x0}\n",
                )),
        )
    };
}

/// Two SHA-512 rounds on `wk[2 * $i..]`, like [`scheduled_rounds4!`]: `$w0`
/// holds the words of these rounds and `$w1` to `$w7` the fourteen that
/// follow.
macro_rules! scheduled_rounds2 {
    (
        $i:literal,
        $a:literal $b:literal $c:literal $d:literal $e:literal $f:literal $g:literal $h:literal,
        $w0:literal $w1:literal $w4:literal $w5:literal $w7:literal
    ) => {
        concat!(
            round64!(concat!("16*", $i), $a $b $c $d $e $f $g $h, "p" "q",
                concat!(
                    "vpalignr {x0}, {", $w1, "}, {", $w0, "}, 8\n",
                    "vpalignr {x3}, {", $w5, "}, {", $w4, "}, 8\n",
                ),
                concat!(
                    "vpsrlq {x1}, {x0}, 1\n",
                    "vpaddq {", $w0, "}, {", $w0, "}, {x3}\n",
                    "vpsllq {x2}, {x0}, 63\n",
                ),
                concat!(
                    "vpshufb {x3}, {x0}, {ror8}\n",
                    "vpsrlq {x0}, {x0}, 7\n",
                    "vpxor {x1}, {x1}, {x2}\n",
                ),
                concat!(
                    "vpxor {x3}, {x3}, {x0}\n",
                    "vpsrlq {x2}, {", $w7, "}, 19\n",
                    "vpxor {x1}, {x1}, {x3}\n",
                )),
            round64!(concat!("16*", $i, "+8"), $h $a $b $c $d $e $f $g, "q" "p",
                concat!(
                    "vpsllq {x3}, {", $w7, "}, 45\n",
                    "vpaddq {", $w0, "}, {", $w0, "}, {x1}\n",
                    "vpsrlq {x1}, {", $w7, "}, 61\n",
                ),
                concat!(
                    "vpxor {x2}, {x2}, {x3}\n",
                    "vpsllq {x3}, {", $w7, "}, 3\n",
                    "vpsrlq {x0}, {", $w7, "}, 6\n",
                ),
                concat!(
                    "vpxor {x1}, {x1}, {x3}\n",
                    "vpxor {x2}, {x2}, {x0}\n",
                    "vpxor {x1}, {x1}, {x2}\n",
                ),
                concat!(
                    "vpaddq {", $w0, "}, {", $w0, "}, {x1}\n",
                    "vpaddq {x0}, {", $w0, "}, xmmword ptr [{k} + 16*", $i, "]\n",
                    "vmovdqa xmmword ptr [{wk} + 16*", $i, "], {x0}\n",
                )),
        )
    };
}

/// Eight rounds without a schedule, `$round` being [`round32!`] or
/// [`round64!`], on eight words of `wk` from `$at`, `$size` bytes each.
macro_rules! rounds8 {
    ($round:ident, $at:literal, $size:literal) => {
        rounds8!(@ $round, $at, $size,
            0 "a" "b" "c" "d" "e" "f" "g" "h" "p" "q",
            1 "h" "a" "b" "c" "d" "e" "f" "g" "q" "p",
            2 "g" "h" "a" "b" "c" "d" "e" "f" "p" "q",
            3 "f" "g" "h" "a" "b" "c" "d" "e" "q" "p",
            4 "e" "f" "g" "h" "a" "b" "c" "d" "p" "q",
            5 "d" "e" "f" "g" "h" "a" "b" "c" "q" "p",
            6 "c" "d" "e" "f" "g" "h" "a" "b" "p" "q",
            7 "b" "c" "d" "e" "f" "g" "h" "a" "q" "p")
    };
    (@ $round:ident, $at:literal, $size:literal, $($n:literal
        $a:literal $b:literal $c:literal $d:literal $e:literal $f:literal $g:literal $h:literal
        $p:literal $q:literal),*) => {
        concat!($(
            $round!(concat!($at, "+", $n, "*", $size), $a $b $c $d $e $f $g $h, $p $q,
                "", "", "", ""),
        )*)
    };
}

/// Sixteen words of the schedule plus their round constants, in `N` vectors.
#[repr(C, align(16))]
struct Scheduled<const N: usize>([[u8; 16]; N]);

/// Compresses `blocks` into `state`.
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn compress256_unchecked(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let big_endian = _mm_set_epi64x(0x0c0d0e0f_08090a0b, 0x04050607_00010203);
    let lo = _mm_setr_epi8(0, 1, 2, 3, 8, 9, 10, 11, -1, -1, -1, -1, -1, -1, -1, -1);
    let hi = _mm_setr_epi8(-1, -1, -1, -1, -1, -1, -1, -1, 0, 1, 2, 3, 8, 9, 10, 11);
    let k = K32.as_chunks::<16>().0;
    let mut wk = Scheduled([[0; 16]; 4]);

    for block in blocks {
        let mut w = [_mm_set_epi64x(0, 0); 4];
        for i in 0..4 {
            w[i] = _mm_shuffle_epi8(load128(&block.as_chunks().0[i]), big_endian);
            let [k0, k1, k2, k3] = k[0].as_chunks().0[i].map(u32::cast_signed);
            store128(
                &mut wk.0[i],
                _mm_add_epi32(w[i], _mm_set_epi32(k3, k2, k1, k0)),
            );
        }
        let [mut w0, mut w1, mut w2, mut w3] = w;
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut bc = b ^ c;
        for k in &k[1..] {
            // SAFETY: `wk` is an exclusive and `k` a shared reference to
            // sixteen words, the 64 bytes that the text accesses from each
            // pointer, and `wk` is aligned for `vmovdqa`. AVX, BMI1 and BMI2
            // are enabled here. The other operands are registers, and the
            // stack is not used.
            unsafe {
                asm!(
                    scheduled_rounds4!(0, "a" "b" "c" "d" "e" "f" "g" "h", "w0" "w1" "w2" "w3"),
                    scheduled_rounds4!(1, "e" "f" "g" "h" "a" "b" "c" "d", "w1" "w2" "w3" "w0"),
                    scheduled_rounds4!(2, "a" "b" "c" "d" "e" "f" "g" "h", "w2" "w3" "w0" "w1"),
                    scheduled_rounds4!(3, "e" "f" "g" "h" "a" "b" "c" "d", "w3" "w0" "w1" "w2"),
                    wk = in(reg) wk.0.as_mut_ptr(),
                    k = in(reg) k.as_ptr(),
                    a = inout(reg) a, b = inout(reg) b, c = inout(reg) c, d = inout(reg) d,
                    e = inout(reg) e, f = inout(reg) f, g = inout(reg) g, h = inout(reg) h,
                    p = inout(reg) bc, q = out(reg) _, u = out(reg) _, v = out(reg) _,
                    w0 = inout(xmm_reg) w0, w1 = inout(xmm_reg) w1,
                    w2 = inout(xmm_reg) w2, w3 = inout(xmm_reg) w3,
                    x0 = out(xmm_reg) _, x1 = out(xmm_reg) _,
                    x2 = out(xmm_reg) _, x3 = out(xmm_reg) _,
                    lo = in(xmm_reg) lo, hi = in(xmm_reg) hi,
                    options(nostack),
                );
            }
        }
        // SAFETY: as above, without `k` and the vectors; `wk` is only read.
        unsafe {
            asm!(
                rounds8!(round32, "0", 4),
                rounds8!(round32, "32", 4),
                wk = in(reg) wk.0.as_ptr(),
                a = inout(reg) a, b = inout(reg) b, c = inout(reg) c, d = inout(reg) d,
                e = inout(reg) e, f = inout(reg) f, g = inout(reg) g, h = inout(reg) h,
                p = inout(reg) bc => _, q = out(reg) _, u = out(reg) _, v = out(reg) _,
                options(pure, readonly, nostack),
            );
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
    zeroize_bytes(wk.0.as_flattened_mut());
}

/// Compresses `blocks` into `state`.
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn compress512_unchecked(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    let big_endian = _mm_set_epi64x(0x08090a0b_0c0d0e0f, 0x00010203_04050607);
    let ror8 = _mm_set_epi64x(0x080f0e0d_0c0b0a09, 0x00070605_04030201);
    let k = K64.as_chunks::<16>().0;
    let mut wk = Scheduled([[0; 16]; 8]);

    for block in blocks {
        let mut w = [_mm_set_epi64x(0, 0); 8];
        for i in 0..8 {
            w[i] = _mm_shuffle_epi8(load128(&block.as_chunks().0[i]), big_endian);
            let [k0, k1] = k[0].as_chunks().0[i].map(u64::cast_signed);
            store128(&mut wk.0[i], _mm_add_epi64(w[i], _mm_set_epi64x(k1, k0)));
        }
        let [
            mut w0,
            mut w1,
            mut w2,
            mut w3,
            mut w4,
            mut w5,
            mut w6,
            mut w7,
        ] = w;
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut bc = b ^ c;
        for k in &k[1..] {
            // SAFETY: as in `compress256_unchecked`; sixteen words are 128
            // bytes here.
            unsafe {
                asm!(
                    scheduled_rounds2!(0, "a" "b" "c" "d" "e" "f" "g" "h", "w0" "w1" "w4" "w5" "w7"),
                    scheduled_rounds2!(1, "g" "h" "a" "b" "c" "d" "e" "f", "w1" "w2" "w5" "w6" "w0"),
                    scheduled_rounds2!(2, "e" "f" "g" "h" "a" "b" "c" "d", "w2" "w3" "w6" "w7" "w1"),
                    scheduled_rounds2!(3, "c" "d" "e" "f" "g" "h" "a" "b", "w3" "w4" "w7" "w0" "w2"),
                    scheduled_rounds2!(4, "a" "b" "c" "d" "e" "f" "g" "h", "w4" "w5" "w0" "w1" "w3"),
                    scheduled_rounds2!(5, "g" "h" "a" "b" "c" "d" "e" "f", "w5" "w6" "w1" "w2" "w4"),
                    scheduled_rounds2!(6, "e" "f" "g" "h" "a" "b" "c" "d", "w6" "w7" "w2" "w3" "w5"),
                    scheduled_rounds2!(7, "c" "d" "e" "f" "g" "h" "a" "b", "w7" "w0" "w3" "w4" "w6"),
                    wk = in(reg) wk.0.as_mut_ptr(),
                    k = in(reg) k.as_ptr(),
                    a = inout(reg) a, b = inout(reg) b, c = inout(reg) c, d = inout(reg) d,
                    e = inout(reg) e, f = inout(reg) f, g = inout(reg) g, h = inout(reg) h,
                    p = inout(reg) bc, q = out(reg) _, u = out(reg) _, v = out(reg) _,
                    w0 = inout(xmm_reg) w0, w1 = inout(xmm_reg) w1,
                    w2 = inout(xmm_reg) w2, w3 = inout(xmm_reg) w3,
                    w4 = inout(xmm_reg) w4, w5 = inout(xmm_reg) w5,
                    w6 = inout(xmm_reg) w6, w7 = inout(xmm_reg) w7,
                    x0 = out(xmm_reg) _, x1 = out(xmm_reg) _,
                    x2 = out(xmm_reg) _, x3 = out(xmm_reg) _,
                    ror8 = in(xmm_reg) ror8,
                    options(nostack),
                );
            }
        }
        // SAFETY: as above, without `k` and the vectors; `wk` is only read.
        unsafe {
            asm!(
                rounds8!(round64, "0", 8),
                rounds8!(round64, "64", 8),
                wk = in(reg) wk.0.as_ptr(),
                a = inout(reg) a, b = inout(reg) b, c = inout(reg) c, d = inout(reg) d,
                e = inout(reg) e, f = inout(reg) f, g = inout(reg) g, h = inout(reg) h,
                p = inout(reg) bc => _, q = out(reg) _, u = out(reg) _, v = out(reg) _,
                options(pure, readonly, nostack),
            );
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
    zeroize_bytes(wk.0.as_flattened_mut());
}

/// [`compress256_unchecked`], safe to call with the tokens.
#[inline(always)]
pub(crate) fn compress256(_: Avx2, _: Bmi, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: the tokens exist only after detection of `avx2`, `bmi1` and
    // `bmi2`, the features the kernel is compiled for.
    unsafe { compress256_unchecked(state, blocks) }
}

/// [`compress512_unchecked`], safe to call with the tokens.
#[inline(always)]
pub(crate) fn compress512(_: Avx2, _: Bmi, state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    // SAFETY: as in `compress256`.
    unsafe { compress512_unchecked(state, blocks) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::XorShift64;

    /// Both kernels against the `sha2` crate for 0 to 17 random blocks, from
    /// random states, then for blocks and states of all ones, which carry in
    /// every addition.
    #[test]
    fn test_kernels_match_sha2() {
        let (Some(avx2), Some(bmi)) = (Avx2::new(), Bmi::new()) else {
            return;
        };
        let mut rng = XorShift64::new(0x9e37_79b9_7f4a_7c15);
        let check = |blocks: &[[u8; 128]], s: [u64; 8]| {
            let (mut actual, mut expected) = (s, s);
            compress512(avx2, bmi, &mut actual, blocks);
            sha2::block_api::compress512(&mut expected, blocks);
            assert_eq!(actual, expected, "SHA-512, {} blocks", blocks.len());

            let blocks = blocks.as_flattened().as_chunks::<64>().0;
            let blocks = &blocks[..blocks.len().saturating_sub(blocks.len() / 2 % 2)];
            let (mut actual, mut expected) = (s.map(|x| x as u32), s.map(|x| x as u32));
            compress256(avx2, bmi, &mut actual, blocks);
            sha2::block_api::compress256(&mut expected, blocks);
            assert_eq!(actual, expected, "SHA-256, {} blocks", blocks.len());
        };
        for n in 0..=17 {
            let blocks: Vec<[u8; 128]> = (0..n)
                .map(|_| core::array::from_fn(|_| rng.next_u64() as u8))
                .collect();
            check(&blocks, core::array::from_fn(|_| rng.next_u64()));
        }
        check(&[[0xff; 128]; 3], [u64::MAX; 8]);
    }
}
