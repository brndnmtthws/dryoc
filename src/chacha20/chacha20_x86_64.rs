//! AVX2 and AVX-512 ChaCha20 keystream, several blocks at a time.
//!
//! Bulk chunks are *lane sets*: lane `i` of every state vector belongs to
//! block `counter + i`, so the ChaCha20 rounds are plain lane-wise arithmetic
//! (the diagonal round is the column round with permuted register names) and
//! the blocks only have to be transposed once at the end, right before being
//! XORed into the data. Runs of at most [`ROW_BLOCKS`] blocks are *row sets*
//! instead: one vector per row of the state, with a block in each 128-bit
//! half. The rows of a block depend on each other, so a row set takes about as
//! long as one block, whether one, two or three of them run side by side.
//! Control flow and memory access are independent of the key and nonce.
//!
//! Wiping: the lane sets stay inside each kernel (the input, transpose, finish
//! and XOR helpers are macros; as `#[inline]` functions they were kept out of
//! line and received stack copies of the lane state and input), so they live in
//! registers or compiler spill slots, which are out of Rust's reach and not
//! wiped: a wipe would only force them into stack slots. The addressable copies
//! are `asm!` memory operands, zeroized once per kernel call: two vectors of
//! the AVX2 lane set, and words `10..16` of the scalar companion block.

use core::arch::asm;
use core::arch::x86_64::{
    __m256i, _mm_add_epi32, _mm_or_si128, _mm_rol_epi32, _mm_setr_epi32, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_xor_si128, _mm256_add_epi32,
    _mm256_add_epi64, _mm256_castsi256_si128, _mm256_or_si256, _mm256_permute2x128_si256,
    _mm256_rol_epi32, _mm256_setr_epi32, _mm256_setr_epi64x, _mm256_shuffle_epi8,
    _mm256_shuffle_epi32, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_xor_si256, _mm512_add_epi32,
    _mm512_rol_epi32, _mm512_xor_si512,
};

use zeroize::Zeroize;

use crate::stream::finish_scalar_block;
use crate::x86_64::{
    Avx2, Avx512, Avx512Vl, Dest, LANES, LANES512, LaneSet, finish_lanes, finish_lanes512,
    input_lanes, input_lanes512, load_words, load128, store_words, store128, xor_block,
};

/// Blocks (including a trailing partial one) a run may hold to be served by
/// [`Kernel::xor_small`](super::Kernel::xor_small): one AVX-512 lane set, or
/// two AVX2 runs.
pub(super) const SMALL_BLOCKS: usize = LANES512;

/// The longest run, in blocks, that takes row sets rather than a lane set.
const ROW_BLOCKS: usize = 6;

/// The x86-64 kernel: the [`LaneSet`] variant its runs use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Kernel(LaneSet);

/// The best kernel the running CPU supports.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    LaneSet::detect().map(Kernel)
}

impl Kernel {
    /// Produces the next `blocks` blocks of `dest`, at most a full run, with
    /// the fastest kernel for that many.
    #[inline]
    fn run(self, state: &[u32; 16], counter: u64, blocks: usize, dest: &mut Dest<'_>) {
        match self.0 {
            LaneSet::Avx2(avx2) if blocks <= ROW_BLOCKS => {
                xor_rows_avx2(avx2, state, counter, blocks, dest)
            }
            LaneSet::Avx512Vl(_, avx512vl) if blocks <= ROW_BLOCKS => {
                xor_rows_avx512vl(avx512vl, state, counter, blocks, dest)
            }
            LaneSet::Avx2(avx2) => xor_chunk_avx2(avx2, state, counter, dest),
            LaneSet::Avx512Vl(_, avx512vl) if blocks <= LANES => {
                xor_chunk_avx512vl(avx512vl, state, counter, dest)
            }
            LaneSet::Avx512(avx512) | LaneSet::Avx512Vl(avx512, _) => {
                xor_chunk_avx512(avx512, state, counter, dest)
            }
        }
    }

    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> alloc::vec::Vec<Kernel> {
        LaneSet::all().into_iter().map(Kernel).collect()
    }
}

impl super::Kernel for Kernel {
    #[inline]
    fn blocks(self) -> usize {
        self.0.blocks()
    }

    /// A row set takes less time than a scalar block, except on Zen 5, and a
    /// 16-block lane set about as long as two.
    #[inline]
    fn tail_min_blocks(self) -> usize {
        match self.0 {
            LaneSet::Avx512Vl(_, avx512vl) if avx512vl.slow_vector_arithmetic() => 2,
            LaneSet::Avx2(_) | LaneSet::Avx512Vl(..) => 1,
            LaneSet::Avx512(_) => 2,
        }
    }

    /// Two runs of row sets take less time than a lane set and a row set for
    /// up to twelve blocks.
    #[inline]
    fn run_blocks(self, blocks: usize) -> usize {
        match self.0 {
            LaneSet::Avx2(_) if (LANES + 1..=2 * ROW_BLOCKS).contains(&blocks) => ROW_BLOCKS,
            _ => self.blocks(),
        }
    }

    /// Out of line at opt-level `z`, which adds no copy: it only forwards `&`
    /// to the cipher's own state, which `ChaCha20` wipes on drop, and the
    /// caller's buffers.
    #[inline]
    fn xor_chunk(
        self,
        state: &[u32; 16],
        counter: u64,
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
    ) {
        let mut dest = Dest::new(self.blocks(), input, output, partial);
        self.run(state, counter, dest.blocks(), &mut dest);
    }

    #[inline]
    fn head_run_blocks(self) -> Option<usize> {
        match self.0 {
            LaneSet::Avx2(_) => Some(ROW_BLOCKS),
            LaneSet::Avx512(_) | LaneSet::Avx512Vl(..) => None,
        }
    }

    /// Writes the head in place, as block 0 of the first run.
    #[inline]
    fn xor_small_with_head(
        self,
        state: &[u32; 16],
        mut counter: u64,
        head: &mut [u8; 64],
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
    ) {
        let mut dest = Dest::new(SMALL_BLOCKS - 1, input, output, partial).with_head(head);
        let mut left = dest.blocks();
        while left > 0 {
            let blocks = self.run_blocks(left).min(left);
            self.run(state, counter, blocks, &mut dest);
            dest.skip(blocks);
            counter = counter.wrapping_add(blocks as u64);
            left -= blocks;
        }
    }

    /// The AVX-512 kernel computes the extra block on the integer ports
    /// alongside the lane set ([`xor_chunk_avx512_with_block`]).
    #[inline]
    fn fuses_extra_block(self) -> bool {
        self.0.fuses_extra_block()
    }

    /// On AVX-512 the extra block's scalar rounds run interleaved with the
    /// lane set's on the otherwise idle integer ports, so it costs about a
    /// third of a dependent scalar block; on AVX2 it is a scalar block after
    /// the run.
    #[inline]
    fn xor_chunk_with_block(
        self,
        state: &[u32; 16],
        counter: u64,
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
        (extra_counter, extra): (u64, &mut [u8; 64]),
    ) {
        match self.0 {
            LaneSet::Avx2(_) => {
                self.xor_chunk(state, counter, input, output, partial);
                crate::stream::xor_scalar_block(
                    state,
                    extra_counter,
                    extra,
                    super::chacha20_soft::block,
                );
            }
            LaneSet::Avx512(avx512) | LaneSet::Avx512Vl(avx512, _) => xor_chunk_avx512_with_block(
                avx512,
                state,
                counter,
                input,
                output,
                partial,
                extra_counter,
                extra,
            ),
        }
    }
}

/// Byte permutations (per 128-bit half) rotating every 32-bit lane left by 16
/// and by 8 bits.
#[repr(C, align(32))]
struct Rotations([[u64; 4]; 2]);

static ROTATIONS: Rotations = Rotations([
    [
        0x0504_0706_0100_0302,
        0x0d0c_0f0e_0908_0b0a,
        0x0504_0706_0100_0302,
        0x0d0c_0f0e_0908_0b0a,
    ],
    [
        0x0605_0407_0201_0003,
        0x0e0d_0c0f_0a09_080b,
        0x0605_0407_0201_0003,
        0x0e0d_0c0f_0a09_080b,
    ],
]);

/// The vectors of [`ROTATIONS`].
#[inline]
#[target_feature(enable = "avx2")]
fn rotation_tables() -> [__m256i; 2] {
    #[cfg_attr(miri, allow(unused_mut))]
    let [mut rot16, mut rot8] = ROTATIONS.0.each_ref().map(|t| load_words(t));
    // Hide the constants: knowing them, LLVM splits a rotation by 16 bits into
    // two shuffles, and rotates both operands of the XOR before one by 8.
    // SAFETY: the empty template leaves both initialized registers unchanged
    // and touches no memory, stack or flags, and the enclosing function is
    // compiled for AVX2.
    #[cfg(not(miri))]
    unsafe {
        asm!(
            "/* {0} {1} */",
            inout(ymm_reg) rot16,
            inout(ymm_reg) rot8,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    [rot16, rot8]
}

/// Rotates every lane left by `$r` bits with two shifts and an OR.
macro_rules! rot {
    ($v:expr, $r:literal) => {{
        let v = $v;
        _mm256_or_si256(
            _mm256_slli_epi32::<$r>(v),
            _mm256_srli_epi32::<{ 32 - $r }>(v),
        )
    }};
}

/// One ChaCha20 quarter round over the four vectors `$a, $b, $c, $d` of
/// `$x`, with [`rotation_tables`] in `$tables`.
macro_rules! quarter_round {
    ($x:ident, $a:literal, $b:literal, $c:literal, $d:literal, $tables:ident) => {
        $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
        $x[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($x[$d], $x[$a]), $tables[0]);
        $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
        $x[$b] = rot!(_mm256_xor_si256($x[$b], $x[$c]), 12);
        $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
        $x[$d] = _mm256_shuffle_epi8(_mm256_xor_si256($x[$d], $x[$a]), $tables[1]);
        $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
        $x[$b] = rot!(_mm256_xor_si256($x[$b], $x[$c]), 7);
    };
}

/// Two quarter rounds side by side, as `asm!` text for `double_rounds_avx2!`.
#[cfg(not(miri))]
macro_rules! quarter_rounds {
    (
        $a0:literal $b0:literal $c0:literal $d0:literal,
        $a1:literal $b1:literal $c1:literal $d1:literal
    ) => {
        concat!(
            quarter_rounds!(@ $a0 $b0 $d0 $a1 $b1 $d1, "0"),
            quarter_rounds!(@ $c0 $d0 $b0 $c1 $d1 $b1, "12", "20"),
            quarter_rounds!(@ $a0 $b0 $d0 $a1 $b1 $d1, "32"),
            quarter_rounds!(@ $c0 $d0 $b0 $c1 $d1 $b1, "7", "25"),
        )
    };
    // x += y; z = (z ^ x) rotated by the table at `$at`.
    (@ $x0:literal $y0:literal $z0:literal $x1:literal $y1:literal $z1:literal, $at:literal) => {
        concat!(
            "vpaddd {", $x0, "}, {", $x0, "}, {", $y0, "}\n",
            "vpaddd {", $x1, "}, {", $x1, "}, {", $y1, "}\n",
            "vpxor {", $z0, "}, {", $z0, "}, {", $x0, "}\n",
            "vpxor {", $z1, "}, {", $z1, "}, {", $x1, "}\n",
            "vpshufb {", $z0, "}, {", $z0, "}, [{tables} + ", $at, "]\n",
            "vpshufb {", $z1, "}, {", $z1, "}, [{tables} + ", $at, "]\n",
        )
    };
    // x += y; z = (z ^ x) rotated by `$left` = 32 - `$right` bits.
    (
        @ $x0:literal $y0:literal $z0:literal $x1:literal $y1:literal $z1:literal,
        $left:literal, $right:literal
    ) => {
        concat!(
            "vpaddd {", $x0, "}, {", $x0, "}, {", $y0, "}\n",
            "vpaddd {", $x1, "}, {", $x1, "}, {", $y1, "}\n",
            "vpxor {", $z0, "}, {", $z0, "}, {", $x0, "}\n",
            "vpxor {", $z1, "}, {", $z1, "}, {", $x1, "}\n",
            "vpslld {t0}, {", $z0, "}, ", $left, "\n",
            "vpslld {t1}, {", $z1, "}, ", $left, "\n",
            "vpsrld {", $z0, "}, {", $z0, "}, ", $right, "\n",
            "vpsrld {", $z1, "}, {", $z1, "}, ", $right, "\n",
            "vpor {", $z0, "}, {", $z0, "}, {t0}\n",
            "vpor {", $z1, "}, {", $z1, "}, {t1}\n",
        )
    };
}

/// Exchanges `{p}` and `{q}` with the two vectors at `{spilled}`.
#[cfg(not(miri))]
macro_rules! exchange_spilled {
    () => {
        concat!(
            "vmovdqa {t0}, [{spilled}]\n",
            "vmovdqa {t1}, [{spilled} + 32]\n",
            "vmovdqa [{spilled}], {p}\n",
            "vmovdqa [{spilled} + 32], {q}\n",
            "vmovdqa {p}, {t0}\n",
            "vmovdqa {q}, {t1}\n",
        )
    };
}

/// Two state vectors in memory.
#[cfg(not(miri))]
#[derive(Zeroize)]
#[repr(C, align(32))]
struct Spilled([[u64; 4]; 2]);

/// The ten double rounds of the AVX2 lane set `$x`.
///
/// The state and the temporaries of the rotations need more than the 16 `ymm`
/// registers. The rounds are `asm!` because LLVM then keeps values in memory
/// that the next step waits for. In pairs of quarter rounds, two vectors of
/// the third row at a time are enough, and the other two wait in `spilled`,
/// which is wiped.
#[cfg(not(miri))]
macro_rules! double_rounds_avx2 {
    ($x:ident) => {{
        let mut spilled = Spilled([[0; 4]; 2]);
        store_words(&mut spilled.0[0], $x[10]);
        store_words(&mut spilled.0[1], $x[11]);
        // SAFETY: AVX2 is enabled here. The block reads the 64 bytes of
        // `ROTATIONS`, and reads and writes the 64 bytes of `spilled`, which is
        // borrowed exclusively; both are aligned to 32 bytes, as `vmovdqa` needs.
        // The other operands are registers, and the stack is not used.
        unsafe {
            asm!(
                "2:",
                quarter_rounds!("a0" "b0" "p" "d0", "a1" "b1" "q" "d1"),
                exchange_spilled!(),
                quarter_rounds!("a2" "b2" "p" "d2", "a3" "b3" "q" "d3"),
                quarter_rounds!("a0" "b1" "p" "d3", "a1" "b2" "q" "d0"),
                exchange_spilled!(),
                quarter_rounds!("a2" "b3" "p" "d1", "a3" "b0" "q" "d2"),
                "dec {n:e}",
                "jnz 2b",
                n = inout(reg) 10u32 => _,
                tables = in(reg) &ROTATIONS,
                spilled = in(reg) &mut spilled,
                a0 = inout(ymm_reg) $x[0], a1 = inout(ymm_reg) $x[1],
                a2 = inout(ymm_reg) $x[2], a3 = inout(ymm_reg) $x[3],
                b0 = inout(ymm_reg) $x[4], b1 = inout(ymm_reg) $x[5],
                b2 = inout(ymm_reg) $x[6], b3 = inout(ymm_reg) $x[7],
                p = inout(ymm_reg) $x[8], q = inout(ymm_reg) $x[9],
                d0 = inout(ymm_reg) $x[12], d1 = inout(ymm_reg) $x[13],
                d2 = inout(ymm_reg) $x[14], d3 = inout(ymm_reg) $x[15],
                t0 = out(ymm_reg) _, t1 = out(ymm_reg) _,
                options(nostack),
            );
        }
        $x[10] = load_words(&spilled.0[0]);
        $x[11] = load_words(&spilled.0[1]);
        spilled.zeroize();
    }};
}

/// Miri cannot execute `asm!`.
#[cfg(miri)]
macro_rules! double_rounds_avx2 {
    ($x:ident) => {
        let tables = rotation_tables();
        for _ in 0..10 {
            super::chacha20_double_round!(quarter_round, $x, tables);
        }
    };
}

/// XORs the keystream for blocks `counter .. counter + LANES` into `dest`. The
/// whole lane set is computed, so a short remainder costs one kernel run
/// rather than a run of dependent scalar blocks.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn xor_chunk_avx2_unchecked(state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
    let initial = input_lanes!(state, counter, 12, 13);
    let mut x = initial;
    double_rounds_avx2!(x);
    finish_lanes!(x, &initial, dest);
}

/// [`xor_chunk_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn xor_chunk_avx2(_: Avx2, state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
    // SAFETY: an `Avx2` token exists only after detection of
    // `avx2`, the feature the kernel is compiled for.
    unsafe { xor_chunk_avx2_unchecked(state, counter, dest) }
}

/// One ChaCha20 quarter round over the four `ymm` vectors `$a, $b, $c, $d`
/// of `$x`, with AVX-512VL rotates, which need no `$tables`.
macro_rules! quarter_round_vl {
    ($x:ident, $a:literal, $b:literal, $c:literal, $d:literal $(, $tables:ident)?) => {
        $(let _ = $tables;)?
        $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
        $x[$d] = _mm256_rol_epi32::<16>(_mm256_xor_si256($x[$d], $x[$a]));
        $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
        $x[$b] = _mm256_rol_epi32::<12>(_mm256_xor_si256($x[$b], $x[$c]));
        $x[$a] = _mm256_add_epi32($x[$a], $x[$b]);
        $x[$d] = _mm256_rol_epi32::<8>(_mm256_xor_si256($x[$d], $x[$a]));
        $x[$c] = _mm256_add_epi32($x[$c], $x[$d]);
        $x[$b] = _mm256_rol_epi32::<7>(_mm256_xor_si256($x[$b], $x[$c]));
    };
}

/// [`xor_chunk_avx2`] with AVX-512VL rotates: every rotation is one
/// `vprold` instead of two shifts and an OR or a byte shuffle, and the 32
/// EVEX `ymm` registers hold the lane set without spills. 256-bit
/// operations issue on three ports where 512-bit ones use two, so for a run
/// of at most eight slots this finishes sooner than the 16-lane set.
#[inline(never)]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn xor_chunk_avx512vl_unchecked(state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
    let initial = input_lanes!(state, counter, 12, 13);
    let mut x = initial;
    for _ in 0..10 {
        super::chacha20_double_round!(quarter_round_vl, x);
    }
    finish_lanes!(x, &initial, dest);
}

/// [`xor_chunk_avx512vl_unchecked`], safe to call with an [`Avx512Vl`]
/// token.
#[inline(always)]
fn xor_chunk_avx512vl(_: Avx512Vl, state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
    // SAFETY: an `Avx512Vl` token exists only after detection of
    // `avx2`, `avx512f` and `avx512vl`, the features the kernel is compiled
    // for.
    unsafe { xor_chunk_avx512vl_unchecked(state, counter, dest) }
}

/// One ChaCha20 quarter round over the four vectors `$a, $b, $c, $d` of
/// `$x`, with AVX-512 rotates.
macro_rules! quarter_round512 {
    ($x:ident, $a:literal, $b:literal, $c:literal, $d:literal) => {
        $x[$a] = _mm512_add_epi32($x[$a], $x[$b]);
        $x[$d] = _mm512_rol_epi32::<16>(_mm512_xor_si512($x[$d], $x[$a]));
        $x[$c] = _mm512_add_epi32($x[$c], $x[$d]);
        $x[$b] = _mm512_rol_epi32::<12>(_mm512_xor_si512($x[$b], $x[$c]));
        $x[$a] = _mm512_add_epi32($x[$a], $x[$b]);
        $x[$d] = _mm512_rol_epi32::<8>(_mm512_xor_si512($x[$d], $x[$a]));
        $x[$c] = _mm512_add_epi32($x[$c], $x[$d]);
        $x[$b] = _mm512_rol_epi32::<7>(_mm512_xor_si512($x[$b], $x[$c]));
    };
}

/// The four rows of `$state`, each in both halves of a vector.
macro_rules! input_rows {
    ($state:expr) => {{
        let s: &[u32; 16] = $state;
        macro_rules! row {
            ($i: literal) => {{
                let [a, b, c, d] = [
                    s[$i] as i32,
                    s[$i + 1] as i32,
                    s[$i + 2] as i32,
                    s[$i + 3] as i32,
                ];
                _mm256_setr_epi32(a, b, c, d, a, b, c, d)
            }};
        }
        [row!(0), row!(4), row!(8), row!(12)]
    }};
}

/// Defines a kernel for `2 * $sets` blocks in row sets, with the contract of
/// [`xor_chunk_avx2_unchecked`]. The vectors of set `$k` are `$a, $b, $c, $d`
/// of `x`, and `$qr` is the quarter round, with `$init` as its tables.
///
/// Between the column and the diagonal rounds, rows `a`, `c` and `d` are
/// rotated and `b` stays in place: a quarter round finishes with `b`, so the
/// next one would wait for its rotation.
///
/// As in the lane sets, the vectors stay in registers and spill slots and are
/// not wiped.
macro_rules! row_kernel {
    (
        $name:ident, $features:literal, $qr:ident, $init:expr, $sets:literal,
        [$(($a:literal $b:literal $c:literal $d:literal $k:literal))*]
    ) => {
        #[inline(never)]
        #[target_feature(enable = $features)]
        fn $name(state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
            let tables = $init;
            let rows = input_rows!(&super::chacha20_soft::block_input(state, counter));
            // The counter is the low half of the last row.
            let counters =
                [$(_mm256_add_epi64(rows[3], _mm256_setr_epi64x(2 * $k, 0, 2 * $k + 1, 0))),*];
            let mut x = [rows[0]; 4 * $sets];
            $(
                x[$b] = rows[1];
                x[$c] = rows[2];
                x[$d] = counters[$k];
            )*
            for _ in 0..10 {
                $($qr!(x, $a, $b, $c, $d, tables);)*
                $(
                    x[$a] = _mm256_shuffle_epi32::<0x93>(x[$a]); // [3, 0, 1, 2]
                    x[$c] = _mm256_shuffle_epi32::<0x39>(x[$c]); // [1, 2, 3, 0]
                    x[$d] = _mm256_shuffle_epi32::<0x4e>(x[$d]); // [2, 3, 0, 1]
                )*
                $($qr!(x, $a, $b, $c, $d, tables);)*
                $(
                    x[$a] = _mm256_shuffle_epi32::<0x39>(x[$a]);
                    x[$c] = _mm256_shuffle_epi32::<0x93>(x[$c]);
                    x[$d] = _mm256_shuffle_epi32::<0x4e>(x[$d]);
                )*
            }
            $(
                let a = _mm256_add_epi32(x[$a], rows[0]);
                let b = _mm256_add_epi32(x[$b], rows[1]);
                let c = _mm256_add_epi32(x[$c], rows[2]);
                let d = _mm256_add_epi32(x[$d], counters[$k]);
                let lo = _mm256_permute2x128_si256::<0x20>(a, b);
                let hi = _mm256_permute2x128_si256::<0x20>(c, d);
                xor_block!(lo, hi, 2 * $k, dest);
                let lo = _mm256_permute2x128_si256::<0x31>(a, b);
                let hi = _mm256_permute2x128_si256::<0x31>(c, d);
                xor_block!(lo, hi, 2 * $k + 1, dest);
            )*
        }
    };
}
macro_rules! row_kernels {
    ($two:ident, $four:ident, $six:ident, $features:literal, $qr:ident, $init:expr) => {
        row_kernel!($two, $features, $qr, $init, 1, [(0 1 2 3 0)]);
        row_kernel!($four, $features, $qr, $init, 2, [(0 1 2 3 0) (4 5 6 7 1)]);
        row_kernel!($six, $features, $qr, $init, 3, [(0 1 2 3 0) (4 5 6 7 1) (8 9 10 11 2)]);
    };
}
row_kernels!(
    xor_rows2_avx2_unchecked,
    xor_rows4_avx2_unchecked,
    xor_rows6_avx2_unchecked,
    "avx2",
    quarter_round,
    rotation_tables()
);
row_kernels!(
    xor_rows2_avx512vl_unchecked,
    xor_rows4_avx512vl_unchecked,
    xor_rows6_avx512vl_unchecked,
    "avx2,avx512f,avx512vl",
    quarter_round_vl,
    ()
);

/// XORs the keystream of up to [`ROW_BLOCKS`] blocks with the smallest row
/// kernel that holds them.
#[inline(always)]
fn xor_rows_avx2(_: Avx2, state: &[u32; 16], counter: u64, blocks: usize, dest: &mut Dest<'_>) {
    let kernel = match blocks {
        ..=2 => xor_rows2_avx2_unchecked,
        3..=4 => xor_rows4_avx2_unchecked,
        _ => xor_rows6_avx2_unchecked,
    };
    // SAFETY: an `Avx2` token exists only after detection of `avx2`, the
    // feature the kernels are compiled for.
    unsafe { kernel(state, counter, dest) }
}

/// [`xor_rows_avx2`] with AVX-512VL rotates.
#[inline(always)]
fn xor_rows_avx512vl(
    _: Avx512Vl,
    state: &[u32; 16],
    counter: u64,
    blocks: usize,
    dest: &mut Dest<'_>,
) {
    let kernel = match blocks {
        ..=2 => xor_rows2_avx512vl_unchecked,
        3..=4 => xor_rows4_avx512vl_unchecked,
        _ => xor_rows6_avx512vl_unchecked,
    };
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernels are compiled for.
    unsafe { kernel(state, counter, dest) }
}

/// Defines HChaCha20: one block of a row set, without the feed-forward. `$qr`
/// is its quarter round, with `$init` as its tables.
///
/// `#[inline(never)]` keeps the schedule independent of the caller. The rows
/// stay in registers.
macro_rules! hchacha20_kernel {
    ($name:ident, $features:literal, $qr:ident, $init:expr) => {
        #[inline(never)]
        #[target_feature(enable = $features)]
        fn $name(constants: [u32; 4], key: &[u8; 32], input: &[u8; 16], output: &mut [u8; 32]) {
            let tables = $init;
            let [c0, c1, c2, c3] = constants.map(|word| word as i32);
            let key = key.as_chunks::<16>().0;
            let mut x = [
                _mm_setr_epi32(c0, c1, c2, c3),
                load128(&key[0]),
                load128(&key[1]),
                load128(input),
            ];
            for _ in 0..10 {
                $qr!(x, tables);
                x[0] = _mm_shuffle_epi32::<0x93>(x[0]);
                x[2] = _mm_shuffle_epi32::<0x39>(x[2]);
                x[3] = _mm_shuffle_epi32::<0x4e>(x[3]);
                $qr!(x, tables);
                x[0] = _mm_shuffle_epi32::<0x39>(x[0]);
                x[2] = _mm_shuffle_epi32::<0x93>(x[2]);
                x[3] = _mm_shuffle_epi32::<0x4e>(x[3]);
            }
            let output = output.as_chunks_mut::<16>().0;
            store128(&mut output[0], x[0]);
            store128(&mut output[1], x[3]);
        }
    };
}

/// [`quarter_round`] over the four rows `$x` of one block.
macro_rules! quarter_round128 {
    ($x:ident, $tables:ident) => {
        macro_rules! rot {
            ($v: expr,$r: literal) => {{
                let v = $v;
                _mm_or_si128(_mm_slli_epi32::<$r>(v), _mm_srli_epi32::<{ 32 - $r }>(v))
            }};
        }
        $x[0] = _mm_add_epi32($x[0], $x[1]);
        $x[3] = _mm_shuffle_epi8(_mm_xor_si128($x[3], $x[0]), $tables[0]);
        $x[2] = _mm_add_epi32($x[2], $x[3]);
        $x[1] = rot!(_mm_xor_si128($x[1], $x[2]), 12);
        $x[0] = _mm_add_epi32($x[0], $x[1]);
        $x[3] = _mm_shuffle_epi8(_mm_xor_si128($x[3], $x[0]), $tables[1]);
        $x[2] = _mm_add_epi32($x[2], $x[3]);
        $x[1] = rot!(_mm_xor_si128($x[1], $x[2]), 7);
    };
}

/// [`quarter_round_vl`] over the four rows `$x` of one block.
macro_rules! quarter_round128_vl {
    ($x:ident, $tables:ident) => {
        let _ = $tables;
        $x[0] = _mm_add_epi32($x[0], $x[1]);
        $x[3] = _mm_rol_epi32::<16>(_mm_xor_si128($x[3], $x[0]));
        $x[2] = _mm_add_epi32($x[2], $x[3]);
        $x[1] = _mm_rol_epi32::<12>(_mm_xor_si128($x[1], $x[2]));
        $x[0] = _mm_add_epi32($x[0], $x[1]);
        $x[3] = _mm_rol_epi32::<8>(_mm_xor_si128($x[3], $x[0]));
        $x[2] = _mm_add_epi32($x[2], $x[3]);
        $x[1] = _mm_rol_epi32::<7>(_mm_xor_si128($x[1], $x[2]));
    };
}

hchacha20_kernel!(
    hchacha20_avx2_unchecked,
    "avx2",
    quarter_round128,
    rotation_tables().map(|table| _mm256_castsi256_si128(table))
);
hchacha20_kernel!(
    hchacha20_avx512vl_unchecked,
    "avx2,avx512f,avx512vl",
    quarter_round128_vl,
    ()
);

/// [`hchacha20_avx2_unchecked`], safe to call with an [`Avx2`] token.
#[inline(always)]
fn hchacha20_avx2(
    _: Avx2,
    constants: [u32; 4],
    key: &[u8; 32],
    input: &[u8; 16],
    output: &mut [u8; 32],
) {
    // SAFETY: an `Avx2` token exists only after detection of `avx2`, the
    // feature the kernel is compiled for.
    unsafe { hchacha20_avx2_unchecked(constants, key, input, output) }
}

/// [`hchacha20_avx512vl_unchecked`], safe to call with an [`Avx512Vl`] token.
#[inline(always)]
fn hchacha20_avx512vl(
    _: Avx512Vl,
    constants: [u32; 4],
    key: &[u8; 32],
    input: &[u8; 16],
    output: &mut [u8; 32],
) {
    // SAFETY: an `Avx512Vl` token exists only after detection of `avx2`,
    // `avx512f` and `avx512vl`, the features the kernel is compiled for.
    unsafe { hchacha20_avx512vl_unchecked(constants, key, input, output) }
}

/// The HChaCha20 kernels, each with the token for its CPU features.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HChaCha20 {
    /// AVX2, on `xmm` registers.
    Avx2(Avx2),
    /// [`HChaCha20::Avx2`] with AVX-512VL rotates.
    Avx512Vl(Avx512Vl),
}

impl HChaCha20 {
    /// The best kernel the running CPU supports, if it is faster than the
    /// portable code.
    #[inline]
    pub(super) fn detect() -> Option<Self> {
        let avx2 = Avx2::new()?;
        match avx2.avx512vl() {
            Some(avx512vl) if avx512vl.slow_vector_arithmetic() => None,
            Some(avx512vl) => Some(Self::Avx512Vl(avx512vl)),
            None => Some(Self::Avx2(avx2)),
        }
    }

    /// See [`ChaCha20::hchacha20`](super::ChaCha20::hchacha20).
    #[inline]
    pub(super) fn run(
        self,
        constants: [u32; 4],
        key: &[u8; 32],
        input: &[u8; 16],
        output: &mut [u8; 32],
    ) {
        match self {
            Self::Avx2(avx2) => hchacha20_avx2(avx2, constants, key, input, output),
            Self::Avx512Vl(avx512vl) => hchacha20_avx512vl(avx512vl, constants, key, input, output),
        }
    }
}

/// XORs the keystream for blocks `counter .. counter + LANES512` into
/// `output`; see [`xor_chunk_avx2`] for the `output`/`partial` contract.
///
/// One 16-block lane set in 16 of the 32 `zmm` registers, so nothing spills,
/// and each rotation is a single `vprold`: a quarter round is twelve
/// instructions on four independent columns, which keeps both 512-bit pipes
/// busy without a second set.
#[inline(never)]
#[target_feature(enable = "avx512f")]
fn xor_chunk_avx512_unchecked(state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
    let initial = input_lanes512!(state, counter, 12, 13);
    let mut x = initial;
    for _ in 0..10 {
        super::chacha20_double_round!(quarter_round512, x);
    }
    finish_lanes512!(x, &initial, dest);
}

/// [`xor_chunk_avx512_unchecked`], safe to call with an [`Avx512`] token.
#[inline(always)]
fn xor_chunk_avx512(_: Avx512, state: &[u32; 16], counter: u64, dest: &mut Dest<'_>) {
    // SAFETY: an `Avx512` token exists only after detection of
    // `avx512f`, the feature the kernel is compiled for.
    unsafe { xor_chunk_avx512_unchecked(state, counter, dest) }
}

/// One scalar ChaCha20 quarter round in the `asm!` template of
/// [`scalar_double_round`]: `$a`, `$b`, `$c` are register operand names, `$d`
/// the byte offset of the fourth word in the memory-resident words at `{p}`,
/// staged through `{t1}` for the quarter round.
macro_rules! scalar_quarter_round_d {
    ($a:literal, $b:literal, $c:literal, $d:literal) => {
        concat!(
            "mov {t1:e}, dword ptr [{p} + ",
            $d,
            "]\n",
            "add {",
            $a,
            ":e}, {",
            $b,
            ":e}\n",
            "xor {t1:e}, {",
            $a,
            ":e}\n",
            "rol {t1:e}, 16\n",
            "add {",
            $c,
            ":e}, {t1:e}\n",
            "xor {",
            $b,
            ":e}, {",
            $c,
            ":e}\n",
            "rol {",
            $b,
            ":e}, 12\n",
            "add {",
            $a,
            ":e}, {",
            $b,
            ":e}\n",
            "xor {t1:e}, {",
            $a,
            ":e}\n",
            "rol {t1:e}, 8\n",
            "add {",
            $c,
            ":e}, {t1:e}\n",
            "xor {",
            $b,
            ":e}, {",
            $c,
            ":e}\n",
            "rol {",
            $b,
            ":e}, 7\n",
            "mov dword ptr [{p} + ",
            $d,
            "], {t1:e}\n",
        )
    };
}

/// [`scalar_quarter_round_d`] with both the third word (offset `$c`, staged
/// through `{t0}`) and the fourth (offset `$d`, through `{t1}`) in memory.
macro_rules! scalar_quarter_round_cd {
    ($a:literal, $b:literal, $c:literal, $d:literal) => {
        concat!(
            "mov {t0:e}, dword ptr [{p} + ",
            $c,
            "]\n",
            "mov {t1:e}, dword ptr [{p} + ",
            $d,
            "]\n",
            "add {",
            $a,
            ":e}, {",
            $b,
            ":e}\n",
            "xor {t1:e}, {",
            $a,
            ":e}\n",
            "rol {t1:e}, 16\n",
            "add {t0:e}, {t1:e}\n",
            "xor {",
            $b,
            ":e}, {t0:e}\n",
            "rol {",
            $b,
            ":e}, 12\n",
            "add {",
            $a,
            ":e}, {",
            $b,
            ":e}\n",
            "xor {t1:e}, {",
            $a,
            ":e}\n",
            "rol {t1:e}, 8\n",
            "add {t0:e}, {t1:e}\n",
            "xor {",
            $b,
            ":e}, {t0:e}\n",
            "rol {",
            $b,
            ":e}, 7\n",
            "mov dword ptr [{p} + ",
            $c,
            "], {t0:e}\n",
            "mov dword ptr [{p} + ",
            $d,
            "], {t1:e}\n",
        )
    };
}

/// One scalar ChaCha20 double round on general purpose registers: words
/// `0..10` are register operands and words `10..16` live in memory, each
/// loaded into a temporary for its quarter round and stored back.
///
/// This exists for [`xor_chunk_avx512_with_block`]: written in Rust, the four
/// independent quarter rounds get SLP-vectorised into 128-bit code, which
/// competes with the 512-bit lane set for the same two vector ports; the
/// `add`/`xor`/`rol` here run on the integer ports the lane set leaves idle.
/// Only 13 general purpose registers are allocatable to `asm!` on x86-64, so
/// six words go through memory (loads and stores use the memory ports).
#[inline(always)]
fn scalar_double_round(x: &mut [u32; 16]) {
    let (regs, mem) = x.split_at_mut(10);
    // SAFETY: a `nostack` block whose only memory accesses are 4-byte loads
    // and stores at offsets 0..24 of `mem`, a valid `&mut [u32; 6]` for the
    // whole block (`p` = `mem.as_mut_ptr()`); every written register is a
    // declared `inout`/`out` operand, and the flags are clobbered as Rust
    // assumes by default. Base x86-64 instructions only.
    unsafe {
        asm!(
            // Column round: (0,4,8,12) (1,5,9,13) (2,6,10,14) (3,7,11,15).
            scalar_quarter_round_d!("x0", "x4", "x8", 8),
            scalar_quarter_round_d!("x1", "x5", "x9", 12),
            scalar_quarter_round_cd!("x2", "x6", 0, 16),
            scalar_quarter_round_cd!("x3", "x7", 4, 20),
            // Diagonal round: (0,5,10,15) (1,6,11,12) (2,7,8,13) (3,4,9,14).
            scalar_quarter_round_cd!("x0", "x5", 0, 20),
            scalar_quarter_round_cd!("x1", "x6", 4, 8),
            scalar_quarter_round_d!("x2", "x7", "x8", 12),
            scalar_quarter_round_d!("x3", "x4", "x9", 16),
            x0 = inout(reg) regs[0],
            x1 = inout(reg) regs[1],
            x2 = inout(reg) regs[2],
            x3 = inout(reg) regs[3],
            x4 = inout(reg) regs[4],
            x5 = inout(reg) regs[5],
            x6 = inout(reg) regs[6],
            x7 = inout(reg) regs[7],
            x8 = inout(reg) regs[8],
            x9 = inout(reg) regs[9],
            p = in(reg) mem.as_mut_ptr(),
            t0 = out(reg) _,
            t1 = out(reg) _,
            options(nostack),
        );
    }
}

/// [`xor_chunk_avx512`] plus one unrelated block: the sixteen lanes and,
/// interleaved double round by double round, the scalar block
/// `extra_counter` on the integer ports ([`scalar_double_round`]), whose raw
/// keystream is XORed into the zero-filled `extra`. The lane set keeps both
/// 512-bit ports busy for about 480 cycles while the scalar block's
/// dependency chain is about 360 cycles long, so the extra block adds
/// roughly a third of a dependent scalar block. The extra block is the key
/// block ahead of a message, or the block after a full chunk: the shapes of
/// the AEAD and secretstream constructions.
#[inline(never)]
#[target_feature(enable = "avx512f")]
fn xor_chunk_avx512_with_block_unchecked(
    state: &[u32; 16],
    counter: u64,
    input: Option<&[u8]>,
    output: &mut [u8],
    partial: Option<&mut [u8; 64]>,
    extra_counter: u64,
    extra: &mut [u8; 64],
) {
    let mut dest = Dest::new(LANES512, input, output, partial);

    let initial = input_lanes512!(state, counter, 12, 13);
    let mut x = initial;
    let scalar_initial = super::chacha20_soft::block_input(state, extra_counter);
    let mut s = scalar_initial;
    for _ in 0..10 {
        super::chacha20_double_round!(quarter_round512, x);
        scalar_double_round(&mut s);
    }
    finish_lanes512!(x, &initial, &mut dest);
    finish_scalar_block(&s, &scalar_initial, None, extra);
    s.zeroize();
}

/// [`xor_chunk_avx512_with_block_unchecked`], safe to call with an
/// [`Avx512`] token.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn xor_chunk_avx512_with_block(
    _: Avx512,
    state: &[u32; 16],
    counter: u64,
    input: Option<&[u8]>,
    output: &mut [u8],
    partial: Option<&mut [u8; 64]>,
    extra_counter: u64,
    extra: &mut [u8; 64],
) {
    // SAFETY: an `Avx512` token exists only after detection of
    // `avx512f`, the feature the kernel is compiled for.
    unsafe {
        xor_chunk_avx512_with_block_unchecked(
            state,
            counter,
            input,
            output,
            partial,
            extra_counter,
            extra,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The register-scheduled scalar double round equals the portable one
    /// for random states.
    #[cfg_attr(miri, ignore = "Miri cannot execute inline assembly")]
    #[test]
    fn test_scalar_double_round_matches_portable() {
        let mut rng = crate::utils::test_util::XorShift64::new(0x5eed_1234_abcd_9876);
        for _ in 0..500 {
            let mut x = [0u32; 16];
            for word in &mut x {
                *word = rng.next_u64() as u32;
            }
            let mut expected = x;
            super::super::chacha20_soft::double_round(&mut expected);
            scalar_double_round(&mut x);
            assert_eq!(x, expected);
        }
    }

    /// Every HChaCha20 kernel the running CPU supports, including those that
    /// [`HChaCha20::detect`] passes over, equals the portable code.
    #[test]
    fn test_hchacha20_kernels_match_portable() {
        let Some(avx2) = Avx2::new() else {
            return;
        };
        let kernels = [
            Some(HChaCha20::Avx2(avx2)),
            avx2.avx512vl().map(HChaCha20::Avx512Vl),
        ];
        let mut rng = crate::utils::test_util::XorShift64::new(0x4c0a_71d2_93be_5f68);
        for _ in 0..if cfg!(miri) { 4 } else { 200 } {
            let constants = core::array::from_fn(|_| rng.next_u64() as u32);
            let key = core::array::from_fn(|_| rng.next_u64() as u8);
            let input = core::array::from_fn(|_| rng.next_u64() as u8);
            let mut expected = [0; 32];
            super::super::chacha20_soft::hchacha20(constants, &key, &input, &mut expected);
            for kernel in kernels.into_iter().flatten() {
                let mut output = [0; 32];
                kernel.run(constants, &key, &input, &mut output);
                assert_eq!(output, expected, "{kernel:?}");
            }
        }
    }

    /// The fused AVX-512 run equals the AVX-512 run for its lanes plus the
    /// scalar block for the unrelated extra counter.
    #[test]
    fn test_avx512_with_block_matches_run_and_scalar_block() {
        let Some(avx512) = Avx512::new() else {
            return;
        };
        crate::x86_64::test_util::check_avx512_with_block(
            super::super::chacha20_soft::block,
            |state, counter, input, output, partial| {
                let mut dest = Dest::new(LANES512, input, output, partial);
                xor_chunk_avx512(avx512, state, counter, &mut dest)
            },
            |state, counter, input, output, partial, extra_counter, extra| {
                xor_chunk_avx512_with_block(
                    avx512,
                    state,
                    counter,
                    input,
                    output,
                    partial,
                    extra_counter,
                    extra,
                )
            },
        );
    }
}
