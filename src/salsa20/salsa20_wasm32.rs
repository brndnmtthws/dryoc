//! WebAssembly `simd128` Salsa20/20 keystream, several blocks at a time.
//!
//! Lane `i` of every state vector belongs to block `counter + i`, so the
//! Salsa20 rounds are plain lane-wise arithmetic and the blocks only have to
//! be transposed once at the end, right before being XORed into the data.
//! Control flow and memory access are independent of the key and nonce.
//!
//! Wiping: the lane sets only flow through inlined helpers, so they are not
//! wiped: they live wherever the compiler puts them, which Rust cannot
//! reliably wipe, and a wipe would only force them into linear memory. At
//! opt-level 3 the kernels have no linear-memory stack frame, so they stay
//! in the engine's registers and spill slots. At opt-level `s` and `z` the
//! kernels get a linear-memory stack frame, and lane-set values spilled to it
//! stay there after the kernel returns. The keystream goes straight into the
//! caller's buffers, which the drivers wipe.

use core::arch::wasm32::{i32x4_add, u32x4_shl, u32x4_shr, v128_or, v128_xor};

use crate::wasm32::{Dest, finish_lanes, input_lanes};
pub(super) use crate::wasm32::{Kernel, detect};

/// Blocks per 4-lane vector set.
const SET_BLOCKS: usize = 4;
/// Lane sets per run.
const SETS: usize = 2;
/// Blocks produced per run.
const BLOCKS: usize = SETS * SET_BLOCKS;

impl super::Kernel for Kernel {
    #[inline]
    fn blocks(self) -> usize {
        BLOCKS
    }

    #[inline]
    fn tail_min(self) -> usize {
        TAIL_MIN * 64
    }

    #[inline]
    fn xor_chunk(
        self,
        state: &[u32; 16],
        counter: u64,
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
    ) {
        if output.len() / 64 + usize::from(partial.is_some()) <= SET_BLOCKS {
            xor_chunk_set(state, counter, input, output, partial);
        } else {
            xor_chunk_wide(state, counter, input, output, partial);
        }
    }
}

const TAIL_MIN: usize = 2;

/// One Salsa20 quarter-round step `x[$b] ^= (x[$a] + x[$c]) <<< $r`, the
/// rotation as two shifts and an OR.
macro_rules! step {
    ($x:ident, $b:literal ^= $a:literal + $c:literal << < $r:literal) => {
        let sum = i32x4_add($x[$a], $x[$c]);
        $x[$b] = v128_xor($x[$b], v128_or(u32x4_shl(sum, $r), u32x4_shr(sum, 32 - $r)));
    };
}

/// XORs the keystream for blocks `counter .. counter + BLOCKS` into
/// `output`, reading the plaintext/ciphertext from `input` (or from `output`
/// itself when `input` is `None`). `output` holds at most `BLOCKS` whole
/// blocks; the following block's raw keystream goes to the zero-filled
/// `partial` when given, and the rest is discarded.
#[inline(never)]
fn xor_chunk_wide(
    state: &[u32; 16],
    counter: u64,
    input: Option<&[u8]>,
    output: &mut [u8],
    partial: Option<&mut [u8; 64]>,
) {
    let mut dest = Dest::new(BLOCKS, input, output, partial);
    let initial_a = input_lanes::<8, 9>(state, counter);
    let initial_b = input_lanes::<8, 9>(state, counter.wrapping_add(SET_BLOCKS as u64));
    let mut a = initial_a;
    let mut b = initial_b;
    for _ in 0..10 {
        super::salsa20_double_round!(step, a);
        super::salsa20_double_round!(step, b);
    }
    finish_lanes(a, &initial_a, 0, &mut dest);
    finish_lanes(b, &initial_b, SET_BLOCKS, &mut dest);
}

/// [`xor_chunk_wide`] for one lane set: blocks `counter .. counter +
/// SET_BLOCKS`.
#[inline(never)]
fn xor_chunk_set(
    state: &[u32; 16],
    counter: u64,
    input: Option<&[u8]>,
    output: &mut [u8],
    partial: Option<&mut [u8; 64]>,
) {
    let mut dest = Dest::new(SET_BLOCKS, input, output, partial);
    let initial = input_lanes::<8, 9>(state, counter);
    let mut x = initial;
    for _ in 0..10 {
        super::salsa20_double_round!(step, x);
    }
    finish_lanes(x, &initial, 0, &mut dest);
}
