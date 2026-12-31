//! SHA-256 compression on AArch64 cores with the `sha2` extension.
//!
//! One `asm!` block runs the whole message loop so the round instructions keep
//! the schedule the hardware likes: each `sha256h`/`sha256h2` pair is issued as
//! soon as its round constant sum exists, with the message-schedule update for
//! the block four groups ahead interleaved between the pairs and the next
//! constant load ahead of both. LLVM reorders the intrinsic form into a
//! dependency chain that runs ~15% slower on Neoverse V-class cores.

use crate::aarch64::Sha2;
use crate::sha2::sha2_soft::K32;

/// Four rounds with the sum of message words and constants in `$sum`, then
/// `$next`, the sum of the following words `$w1` and their constants. While
/// message words are still to be computed, `$w`, the words of these rounds,
/// becomes the ones sixteen rounds later, from itself and `$w1` to `$w3`.
#[rustfmt::skip]
macro_rules! group {
    ($sum:literal, $next:literal, $w1:literal $(; $w:literal, $w2:literal, $w3:literal)?) => {
        concat!(
            "ld1 {{v1.4s}}, [x3], #16\n",
            $("sha256su0 v", $w, ".4s, v", $w1, ".4s\n",)?
            "mov v2.16b, v22.16b\n",
            "sha256h q22, q23, v", $sum, ".4s\n",
            "sha256h2 q23, q2, v", $sum, ".4s\n",
            "add v", $next, ".4s, v", $w1, ".4s, v1.4s\n",
            $("sha256su1 v", $w, ".4s, v", $w2, ".4s, v", $w3, ".4s\n",)?
        )
    };
}

/// Compresses `blocks` into `state` using the `sha2` instructions.
#[target_feature(enable = "sha2")]
fn compress_unchecked(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    if blocks.is_empty() {
        return;
    }
    // SAFETY: `state` is a valid 32-byte in/out buffer and `blocks` holds
    // `blocks.len()` readable 64-byte blocks; the loop reads exactly those
    // bytes and `K32` (256 bytes) through `x3`. Only the declared
    // registers and the two pointer/counter operands are written; the
    // block touches no stack and no memory other than `state`.
    unsafe {
        core::arch::asm!(
            "ld1 {{v22.4s, v23.4s}}, [{st}]",
            "2:",
            "ld1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [{blk}], #64",
            "mov x3, {k}",
            "ld1 {{v0.4s}}, [x3], #16",
            "rev32 v16.16b, v16.16b",
            "rev32 v17.16b, v17.16b",
            "rev32 v18.16b, v18.16b",
            "rev32 v19.16b, v19.16b",
            "mov v20.16b, v22.16b",
            "mov v21.16b, v23.16b",
            "add v4.4s, v16.4s, v0.4s",
            group!(4, 5, 17; 16, 18, 19),
            group!(5, 4, 18; 17, 19, 16),
            group!(4, 5, 19; 18, 16, 17),
            group!(5, 4, 16; 19, 17, 18),
            group!(4, 5, 17; 16, 18, 19),
            group!(5, 4, 18; 17, 19, 16),
            group!(4, 5, 19; 18, 16, 17),
            group!(5, 4, 16; 19, 17, 18),
            group!(4, 5, 17; 16, 18, 19),
            group!(5, 4, 18; 17, 19, 16),
            group!(4, 5, 19; 18, 16, 17),
            group!(5, 4, 16; 19, 17, 18),
            group!(4, 5, 17),
            group!(5, 4, 18),
            group!(4, 5, 19),
            // The last four rounds: no further words or constants.
            "mov v2.16b, v22.16b",
            "sha256h q22, q23, v5.4s",
            "sha256h2 q23, q2, v5.4s",
            "add v22.4s, v22.4s, v20.4s",
            "add v23.4s, v23.4s, v21.4s",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "st1 {{v22.4s, v23.4s}}, [{st}]",
            st = in(reg) state.as_mut_ptr(),
            blk = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) blocks.len() => _,
            k = in(reg) K32.as_ptr(),
            out("x3") _,
            out("v0") _, out("v1") _, out("v2") _, out("v4") _, out("v5") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            options(nostack),
        );
    }
}

/// [`compress_unchecked`], safe to call with a [`Sha2`] token.
#[inline(always)]
pub(super) fn compress(_: Sha2, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: a `Sha2` token exists only after detection of `sha2`,
    // the feature the compression is compiled for.
    unsafe { compress_unchecked(state, blocks) }
}
