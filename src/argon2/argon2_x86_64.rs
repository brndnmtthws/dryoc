//! AVX2 and AVX-512 Argon2 block compression.
//!
//! The 1 KiB block is 32 vectors of four 64-bit words (or 16 of eight). The
//! permutation `P` is a message-less BLAKE2b round (with the fBlaMka mixing)
//! over each of the eight 16-word rows and then over each of the eight
//! 16-word columns. A 16-word state is held as four vectors (rows `a`, `b`,
//! `c`, `d` of its 4x4 layout), so the four `G` mixings of a step are one
//! lane-wise `G`, and rotating `b`, `c`, `d` by one, two and three lanes
//! lines the diagonals up in columns. Independent states are interleaved
//! statement by statement so that their dependency chains overlap.
//!
//! The AVX2 kernel runs two states at a time, which with the two rotation
//! tables is what sixteen registers hold. The AVX-512 kernel puts two states
//! side by side in each vector and runs all eight at once, so the block stays
//! in sixteen registers from the first load to the last store and turning the
//! rows into columns is one permutation per register. Both XOR the inputs in
//! as they load them and the feed-forward as they store the result, and tell
//! the caller's [`Prefetch`] the new block's first word as soon as it is
//! final, which is well before the rest of the block is.
//!
//! Control flow and memory access are independent of the data, except for the
//! address [`Prefetch`] derives from the first word: that of the reference
//! block the caller reads next, which Argon2 defines to depend on it.
//!
//! Zeroization: besides registers, the kernels work in the caller's `dst` and
//! `scratch` blocks. Both are [`Block`]s, which wipe themselves on drop.
//! `fill_block_avx2_unchecked` and `fill_block_avx512_unchecked` are out of
//! line at every opt-level, which adds no copy: they only get references to
//! blocks. Every step on the vectors inside them is a macro or a few-intrinsic
//! `#[inline]` helper and [`Prefetch::start`] is `#[inline(always)]`, so at
//! every opt-level they call no functions with vectors live and the vectors
//! live only in registers. Rust cannot reliably wipe registers, and wiping
//! these values would force them into memory, so the kernels add no wipes of
//! their own.

use core::arch::x86_64::{
    _mm_cvtsi128_si64, _mm256_add_epi64, _mm256_mul_epu32, _mm256_permute2x128_si256,
    _mm256_permute4x64_epi64, _mm256_shuffle_epi8, _mm256_xor_si256, _mm512_add_epi64,
    _mm512_castsi512_si128, _mm512_mul_epu32, _mm512_permutex_epi64, _mm512_permutex2var_epi64,
    _mm512_permutexvar_epi64, _mm512_ror_epi64, _mm512_setr_epi64, _mm512_shuffle_i64x2,
    _mm512_xor_si512,
};
use core::hint::black_box;

use super::{Block, Prefetch};
use crate::x86_64::{
    Avx2, Avx512, load_words, load_words512, ror16_table, ror24_table, ror32, ror63, store_words,
    store_words512,
};

/// A vector kernel the running CPU has been verified to support: each
/// variant holds the token for the CPU feature its kernel is compiled for,
/// which is what makes [`Kernel::fill_block`] safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kernel {
    /// AVX2: two 16-word states at a time in eight `ymm` registers.
    Avx2(Avx2),
    /// AVX-512F: all eight 16-word states in sixteen `zmm` registers.
    Avx512(Avx512),
}

/// The best kernel the running CPU supports.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    if let Some(avx512) = Avx512::new() {
        Some(Kernel::Avx512(avx512))
    } else {
        Avx2::new().map(Kernel::Avx2)
    }
}

impl Kernel {
    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Kernel> {
        let mut kernels = alloc::vec::Vec::new();
        if let Some(avx2) = Avx2::new() {
            kernels.push(Kernel::Avx2(avx2));
        }
        if let Some(avx512) = Avx512::new() {
            kernels.push(Kernel::Avx512(avx512));
        }
        kernels
    }

    /// Overwrites `dst` with `P(R) ^ R [^ old dst]` for `R = prev_block ^
    /// ref_block`; see [`super::fill_block`].
    #[inline]
    pub(super) fn fill_block(
        self,
        dst: &mut Block,
        prev_block: &Block,
        ref_block: &Block,
        xor_old: bool,
        scratch: &mut Block,
        prefetch: Option<Prefetch>,
    ) {
        match self {
            Kernel::Avx2(avx2) => {
                fill_block_avx2(avx2, dst, prev_block, ref_block, xor_old, scratch, prefetch)
            }
            Kernel::Avx512(avx512) => fill_block_avx512(
                avx512, dst, prev_block, ref_block, xor_old, scratch, prefetch,
            ),
        }
    }
}

/// `x = x + y + 2 * lo32(x) * lo32(y)` per lane, the Argon2 fBlaMka mixing
/// function, for every `($x, $y)`. `vpmuludq` multiplies exactly the low 32
/// bits of each lane.
macro_rules! fblamka {
    ($mul:ident, $add:ident; $(($x:ident, $y:ident)),+) => {
        $(
            let product = $mul($x, $y);
            $x = $add($add($x, $y), $add(product, product));
        )+
    };
}

/// The lane-wise `G` mixings of one step (columns or diagonals) over the rows
/// `$a, $b, $c, $d` of every state, statement by statement across the states.
/// `$ror32` to `$ror63` rotate the lanes of a vector right.
///
/// This and the rounds are macros rather than `#[target_feature]` functions,
/// which cannot be `#[inline(always)]`: at opt-level `z` LLVM kept such a
/// round out of line and passed it the states (a copy of the password-derived
/// block) and its result through memory.
macro_rules! g {
    (
        $mul:ident, $add:ident, $xor:ident, $ror32:ident, $ror24:ident, $ror16:ident, $ror63:ident;
        $(($a:ident, $b:ident, $c:ident, $d:ident)),+
    ) => {
        fblamka!($mul, $add; $(($a, $b)),+);
        $($d = $ror32!($xor($d, $a));)+
        fblamka!($mul, $add; $(($c, $d)),+);
        $($b = $ror24!($xor($b, $c));)+
        fblamka!($mul, $add; $(($a, $b)),+);
        $($d = $ror16!($xor($d, $a));)+
        fblamka!($mul, $add; $(($c, $d)),+);
        $($b = $ror63!($xor($b, $c));)+
    };
}

/// Row `$row` (`a` to `d` for 0 to 3) of the column states `2 * $i` and
/// `2 * $i + 1`: the low and the high 128-bit halves of vectors `8 * $row +
/// $i` and `8 * $row + 4 + $i`.
macro_rules! load_column_rows {
    ($v:ident, $i:ident, $row:literal) => {{
        let lo = load_words(&$v[8 * $row + $i]);
        let hi = load_words(&$v[8 * $row + 4 + $i]);
        (
            _mm256_permute2x128_si256::<0x20>(lo, hi),
            _mm256_permute2x128_si256::<0x31>(lo, hi),
        )
    }};
}

/// [`Kernel::fill_block`] on 256-bit vectors, with the old contents of `dst`
/// XORed in when `XOR_OLD`: a round over every pair of 16-word rows, then over
/// every pair of 16-word columns. `dst` holds the states between the two
/// passes and `scratch` the feed-forward `R [^ old dst]`.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn fill_block_avx2_unchecked<const XOR_OLD: bool>(
    dst: &mut Block,
    prev_block: &Block,
    ref_block: &Block,
    scratch: &mut Block,
    prefetch: Option<Prefetch>,
) {
    let r24 = ror24_table();
    let r16 = ror16_table();
    macro_rules! ror24 {
        ($x:expr) => {
            _mm256_shuffle_epi8($x, r24)
        };
    }
    macro_rules! ror16 {
        ($x:expr) => {
            _mm256_shuffle_epi8($x, r16)
        };
    }
    macro_rules! ror32 {
        ($x:expr) => {
            ror32($x)
        };
    }
    macro_rules! ror63 {
        ($x:expr) => {
            ror63($x)
        };
    }
    macro_rules! g256 {
        ($($state:tt),+) => {
            g!(
                _mm256_mul_epu32, _mm256_add_epi64, _mm256_xor_si256, ror32, ror24, ror16, ror63;
                $($state),+
            )
        };
    }
    // One message-less BLAKE2b round over each state.
    macro_rules! round {
        ($(($a:ident, $b:ident, $c:ident, $d:ident)),+) => {
            g256!($(($a, $b, $c, $d)),+);
            // Rotate rows 1..4 by 1..3 lanes so each diagonal is a column.
            $(
                $b = _mm256_permute4x64_epi64::<0x39>($b);
                $c = _mm256_permute4x64_epi64::<0x4E>($c);
                $d = _mm256_permute4x64_epi64::<0x93>($d);
            )+
            g256!($(($a, $b, $c, $d)),+);
            $(
                $b = _mm256_permute4x64_epi64::<0x93>($b);
                $c = _mm256_permute4x64_epi64::<0x4E>($c);
                $d = _mm256_permute4x64_epi64::<0x39>($d);
            )+
        };
    }

    // Element `k` of each holds block words `4k .. 4k + 4`.
    let v = dst.v.as_chunks_mut::<4>().0;
    let prev_block = prev_block.v.as_chunks::<4>().0;
    let ref_block = ref_block.v.as_chunks::<4>().0;
    let feed = scratch.v.as_chunks_mut::<4>().0;

    // Vector `$k` of `R`, saving its feed-forward.
    macro_rules! input {
        ($k:expr) => {{
            let r = _mm256_xor_si256(load_words(&prev_block[$k]), load_words(&ref_block[$k]));
            let f = if XOR_OLD {
                _mm256_xor_si256(r, load_words(&v[$k]))
            } else {
                r
            };
            store_words(&mut feed[$k], f);
            r
        }};
    }
    // Rows `2i` and `2i + 1` are words `32i .. 32i + 16` and `32i + 16 ..
    // 32i + 32`: vectors `8i .. 8i + 4` and `8i + 4 .. 8i + 8`, each already
    // in `a, b, c, d` order.
    for i in 0..4 {
        let mut a0 = input!(8 * i);
        let mut b0 = input!(8 * i + 1);
        let mut c0 = input!(8 * i + 2);
        let mut d0 = input!(8 * i + 3);
        let mut a1 = input!(8 * i + 4);
        let mut b1 = input!(8 * i + 5);
        let mut c1 = input!(8 * i + 6);
        let mut d1 = input!(8 * i + 7);
        round!((a0, b0, c0, d0), (a1, b1, c1, d1));
        store_words(&mut v[8 * i], a0);
        store_words(&mut v[8 * i + 1], b0);
        store_words(&mut v[8 * i + 2], c0);
        store_words(&mut v[8 * i + 3], d0);
        store_words(&mut v[8 * i + 4], a1);
        store_words(&mut v[8 * i + 5], b1);
        store_words(&mut v[8 * i + 6], c1);
        store_words(&mut v[8 * i + 7], d1);
    }

    // Inverse of `load_column_rows!`, with the feed-forward XORed in.
    macro_rules! store_column_rows {
        ($i:ident, $row:literal, $x0:ident, $x1:ident) => {
            let lo = _mm256_permute2x128_si256::<0x20>($x0, $x1);
            let hi = _mm256_permute2x128_si256::<0x31>($x0, $x1);
            let (j, k) = (8 * $row + $i, 8 * $row + 4 + $i);
            store_words(&mut v[j], _mm256_xor_si256(lo, load_words(&feed[j])));
            store_words(&mut v[k], _mm256_xor_si256(hi, load_words(&feed[k])));
        };
    }
    // Column `2i` is the word pairs `(16k + 4i, 16k + 4i + 1)` for `k` in
    // `0..8`, column `2i + 1` the pairs `(16k + 4i + 2, 16k + 4i + 3)`: the
    // low and high 128-bit halves of vectors `4k + i`. Row `a` of column `2i`
    // is the low halves of vectors `i` and `4 + i`, row `a` of column `2i + 1`
    // their high halves, and so on for `b`, `c`, `d`.
    for i in 0..4 {
        let (mut a0, mut a1) = load_column_rows!(v, i, 0);
        let (mut b0, mut b1) = load_column_rows!(v, i, 1);
        let (mut c0, mut c1) = load_column_rows!(v, i, 2);
        let (mut d0, mut d1) = load_column_rows!(v, i, 3);
        round!((a0, b0, c0, d0), (a1, b1, c1, d1));
        store_column_rows!(i, 0, a0, a1);
        store_column_rows!(i, 1, b0, b1);
        store_column_rows!(i, 2, c0, c1);
        store_column_rows!(i, 3, d0, d1);
        if i == 0
            && let Some(prefetch) = prefetch
        {
            prefetch.start(v[0][0]);
        }
    }
}

/// [`fill_block_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn fill_block_avx2(
    _: Avx2,
    dst: &mut Block,
    prev_block: &Block,
    ref_block: &Block,
    xor_old: bool,
    scratch: &mut Block,
    prefetch: Option<Prefetch>,
) {
    let kernel = if xor_old {
        fill_block_avx2_unchecked::<true>
    } else {
        fill_block_avx2_unchecked::<false>
    };
    // SAFETY: an `Avx2` token exists only after detection of `avx2`,
    // the feature the kernel is compiled for.
    unsafe { kernel(dst, prev_block, ref_block, scratch, prefetch) }
}

/// [`Kernel::fill_block`] on 512-bit vectors, with the old contents of `dst`
/// XORed in when `XOR_OLD`: one round over all eight 16-word rows, then one
/// over all eight 16-word columns. `scratch` holds the feed-forward `R [^ old
/// dst]` in between.
#[inline(never)]
#[target_feature(enable = "avx512f")]
fn fill_block_avx512_unchecked<const XOR_OLD: bool>(
    dst: &mut Block,
    prev_block: &Block,
    ref_block: &Block,
    scratch: &mut Block,
    prefetch: Option<Prefetch>,
) {
    macro_rules! ror32 {
        ($x:expr) => {
            _mm512_ror_epi64::<32>($x)
        };
    }
    macro_rules! ror24 {
        ($x:expr) => {
            _mm512_ror_epi64::<24>($x)
        };
    }
    macro_rules! ror16 {
        ($x:expr) => {
            _mm512_ror_epi64::<16>($x)
        };
    }
    macro_rules! ror63 {
        ($x:expr) => {
            _mm512_ror_epi64::<63>($x)
        };
    }
    // The step on the columns and then on the diagonals, which leaves rows
    // `b`, `c` and `d` rotated by one, two and three lanes.
    macro_rules! g512 {
        ($($state:tt),+) => {
            g!(
                _mm512_mul_epu32, _mm512_add_epi64, _mm512_xor_si512, ror32, ror24, ror16, ror63;
                $($state),+
            )
        };
    }
    macro_rules! round {
        ($(($a:ident, $b:ident, $c:ident, $d:ident)),+) => {
            g512!($(($a, $b, $c, $d)),+);
            $(
                $b = _mm512_permutex_epi64::<0x39>($b);
                $c = _mm512_permutex_epi64::<0x4E>($c);
                $d = _mm512_permutex_epi64::<0x93>($d);
            )+
            g512!($(($a, $b, $c, $d)),+);
        };
    }

    // Element `k` of each holds block words `8k .. 8k + 8`.
    let v = dst.v.as_chunks_mut::<8>().0;
    let prev_block = prev_block.v.as_chunks::<8>().0;
    let ref_block = ref_block.v.as_chunks::<8>().0;
    let feed = scratch.v.as_chunks_mut::<8>().0;

    // Vector `$k` of `R`, saving its feed-forward.
    macro_rules! input {
        ($k:expr) => {{
            let r = _mm512_xor_si512(
                load_words512(&prev_block[$k]),
                load_words512(&ref_block[$k]),
            );
            let f = if XOR_OLD {
                _mm512_xor_si512(r, load_words512(&v[$k]))
            } else {
                r
            };
            store_words512(&mut feed[$k], f);
            r
        }};
    }
    // Row `2i` is vectors `4i` (`a`, `b`) and `4i + 1` (`c`, `d`), row
    // `2i + 1` the two after them: `xi` gets row `x` of both states, that of
    // row `2i` in its low half.
    macro_rules! load_rows {
        ($i:literal) => {{
            let ab0 = input!(4 * $i);
            let cd0 = input!(4 * $i + 1);
            let ab1 = input!(4 * $i + 2);
            let cd1 = input!(4 * $i + 3);
            (
                _mm512_shuffle_i64x2::<0x44>(ab0, ab1),
                _mm512_shuffle_i64x2::<0xEE>(ab0, ab1),
                _mm512_shuffle_i64x2::<0x44>(cd0, cd1),
                _mm512_shuffle_i64x2::<0xEE>(cd0, cd1),
            )
        }};
    }
    let (mut a0, mut b0, mut c0, mut d0) = load_rows!(0);
    let (mut a1, mut b1, mut c1, mut d1) = load_rows!(1);
    let (mut a2, mut b2, mut c2, mut d2) = load_rows!(2);
    let (mut a3, mut b3, mut c3, mut d3) = load_rows!(3);
    // Keeps LLVM from replacing the loads of the feed-forward below with the
    // values stored above, which would hold another sixteen vectors live
    // through both rounds: more than there are registers, so that it spilled
    // up to fourteen of them, words of the password-derived block, to the
    // stack.
    let feed = black_box(scratch).v.as_chunks::<8>().0;
    round!(
        (a0, b0, c0, d0),
        (a1, b1, c1, d1),
        (a2, b2, c2, d2),
        (a3, b3, c3, d3)
    );

    // Vector `xi` holds words `(p0, p1, p2, p3)` of row `2i` and then of row
    // `2i + 1`, where the pairs `(p0, p1)` belong to one column state and
    // `(p2, p3)` to the next. Columns `0`, `2` (from `a`), `4`, `6` (from `b`)
    // and so on want both rows' first pairs in the low half and both second
    // pairs in the high half: `(0, 1, 4, 5, 2, 3, 6, 7)`, with the indices of
    // `b`, `c` and `d` also undoing the rotation the round left. For `c` that
    // is a move of whole pairs, as it is for `a`.
    let turn_b = _mm512_setr_epi64(3, 0, 7, 4, 1, 2, 5, 6);
    let turn_d = _mm512_setr_epi64(1, 2, 5, 6, 3, 0, 7, 4);
    macro_rules! turn {
        ($(($a:ident, $b:ident, $c:ident, $d:ident)),+) => {
            $(
                $a = _mm512_shuffle_i64x2::<0xD8>($a, $a);
                $b = _mm512_permutexvar_epi64(turn_b, $b);
                $c = _mm512_shuffle_i64x2::<0x8D>($c, $c);
                $d = _mm512_permutexvar_epi64(turn_d, $d);
            )+
        };
    }
    turn!(
        (a0, b0, c0, d0),
        (a1, b1, c1, d1),
        (a2, b2, c2, d2),
        (a3, b3, c3, d3)
    );

    // The columns' rows `a` to `d` are the vectors of rows `0` and `1`, `2`
    // and `3`, and so on. The states of `a` and `b` go first: the new block's
    // first word is in `a0`, and so known halfway through the round.
    round!((a0, a1, a2, a3), (b0, b1, b2, b3));
    if let Some(prefetch) = prefetch {
        let word = _mm_cvtsi128_si64(_mm512_castsi512_si128(a0)) as u64;
        prefetch.start(feed[0][0] ^ word);
    }
    round!((c0, c1, c2, c3), (d0, d1, d2, d3));

    // Back to block order, undoing `turn!` and the rotations of the columns'
    // rows: none for the vectors of rows `0` and `1`, one lane for `2` and
    // `3`, two for `4` and `5` and three for `6` and `7`.
    let merge0 = _mm512_setr_epi64(3, 0, 7, 4, 11, 8, 15, 12);
    let merge1 = _mm512_setr_epi64(1, 2, 5, 6, 9, 10, 13, 14);
    macro_rules! output {
        ($k:expr, $x:expr) => {
            store_words512(&mut v[$k], _mm512_xor_si512($x, load_words512(&feed[$k])))
        };
    }
    output!(0, _mm512_shuffle_i64x2::<0x88>(a0, b0));
    output!(1, _mm512_shuffle_i64x2::<0x88>(c0, d0));
    output!(2, _mm512_shuffle_i64x2::<0xDD>(a0, b0));
    output!(3, _mm512_shuffle_i64x2::<0xDD>(c0, d0));
    output!(4, _mm512_permutex2var_epi64(a1, merge0, b1));
    output!(5, _mm512_permutex2var_epi64(c1, merge0, d1));
    output!(6, _mm512_permutex2var_epi64(a1, merge1, b1));
    output!(7, _mm512_permutex2var_epi64(c1, merge1, d1));
    output!(8, _mm512_shuffle_i64x2::<0xDD>(a2, b2));
    output!(9, _mm512_shuffle_i64x2::<0xDD>(c2, d2));
    output!(10, _mm512_shuffle_i64x2::<0x88>(a2, b2));
    output!(11, _mm512_shuffle_i64x2::<0x88>(c2, d2));
    output!(12, _mm512_permutex2var_epi64(a3, merge1, b3));
    output!(13, _mm512_permutex2var_epi64(c3, merge1, d3));
    output!(14, _mm512_permutex2var_epi64(a3, merge0, b3));
    output!(15, _mm512_permutex2var_epi64(c3, merge0, d3));
}

/// [`fill_block_avx512_unchecked`], safe to call with an [`Avx512`] token.
#[inline(always)]
fn fill_block_avx512(
    _: Avx512,
    dst: &mut Block,
    prev_block: &Block,
    ref_block: &Block,
    xor_old: bool,
    scratch: &mut Block,
    prefetch: Option<Prefetch>,
) {
    let kernel = if xor_old {
        fill_block_avx512_unchecked::<true>
    } else {
        fill_block_avx512_unchecked::<false>
    };
    // SAFETY: an `Avx512` token exists only after detection of `avx512f`,
    // the feature the kernel is compiled for.
    unsafe { kernel(dst, prev_block, ref_block, scratch, prefetch) }
}
