//! SHA-512 compression on AArch64 cores with the `sha3` extension (which
//! carries the SHA-512 instructions).
//!
//! The whole block loop is one `asm!` block. Each `step!` performs two rounds:
//! the round-constant sum for the current message word is formed, rotated and
//! added to the fourth state vector, `sha512h` mixes it with the `ext`-shifted
//! neighbouring state words, and `sha512h2` produces the new fourth word while
//! the second word absorbs the intermediate. State roles rotate right every
//! step, so the vectors are passed by number rather than moved. `sched!`
//! extends the message schedule one step ahead of its use, so its latency
//! hides behind the hash chain. This ordering runs ~4% faster than LLVM's
//! scheduling of the intrinsic form on Neoverse V-class cores.

use crate::aarch64::Sha3;
use crate::sha2::sha2_soft::K64;

/// Two rounds: `$t` receives the new fourth state word, `$nb` the new
/// second word; `$w` is the scheduled message word for these rounds, `$k`
/// holds their constants and `$kn`, if given, receives the next pair's.
#[rustfmt::skip]
macro_rules! step {
    (
        $t:expr, $a:expr, $b:expr, $c:expr, $d:expr, $nb:expr, $w:expr, $k:expr $(, $kn:expr)?
    ) => {
        concat!(
            "add v", $t, ".2d, v", $w, ".2d, v", $k, ".2d\n",
            $("ld1 {{v", $kn, ".2d}}, [x3], #16\n",)?
            "ext v", $t, ".16b, v", $t, ".16b, v", $t, ".16b, #8\n",
            "ext v4.16b, v", $c, ".16b, v", $d, ".16b, #8\n",
            "ext v5.16b, v", $b, ".16b, v", $c, ".16b, #8\n",
            "add v", $t, ".2d, v", $t, ".2d, v", $d, ".2d\n",
            "sha512h q", $t, ", q4, v5.2d\n",
            "add v", $nb, ".2d, v", $b, ".2d, v", $t, ".2d\n",
            "sha512h2 q", $t, ", q", $b, ", v", $a, ".2d\n",
        )
    };
}

/// Message schedule: `W[j] += sigma0(W[j+1]) + W[j+9] + sigma1(W[j+14])`
/// on the eight two-word vectors, i.e. `$w` from `$w1`, `$w7` and the
/// odd/even straddle of `$w4`/`$w5`, with `$tmp` as scratch.
#[rustfmt::skip]
macro_rules! sched {
    ($tmp:expr, $w:expr, $w1:expr, $w4:expr, $w5:expr, $w7:expr) => {
        concat!(
            "sha512su0 v", $w, ".2d, v", $w1, ".2d\n",
            "ext v", $tmp, ".16b, v", $w4, ".16b, v", $w5, ".16b, #8\n",
            "sha512su1 v", $w, ".2d, v", $w7, ".2d, v", $tmp, ".2d\n",
        )
    };
}

/// The register [`compress2_unchecked`] uses for state B where state A has
/// register `$n`: the working state in v24-v29, the schedule in v16-v23.
#[rustfmt::skip]
macro_rules! b {
    (24) => { 30 }; (25) => { 31 }; (26) => { 3 }; (27) => { 6 }; (28) => { 7 }; (29) => { 8 };
    (16) => { 9 }; (17) => { 10 }; (18) => { 11 }; (19) => { 12 };
    (20) => { 13 }; (21) => { 14 }; (22) => { 15 }; (23) => { 2 };
}

/// [`step!`] on state A and then on state B, which shares the constants.
macro_rules! step2 {
    (
        $t:tt, $a:tt, $b:tt, $c:tt, $d:tt, $nb:tt, $w:tt, $k:tt $(, $kn:tt)?
    ) => {
        concat!(
            step!($t, $a, $b, $c, $d, $nb, $w, $k $(, $kn)?),
            step!(b!($t), b!($a), b!($b), b!($c), b!($d), b!($nb), b!($w), $k),
        )
    };
}

/// [`sched!`] on state A's schedule and then on state B's.
macro_rules! sched2 {
    ($tmp:tt, $w:tt, $w1:tt, $w4:tt, $w5:tt, $w7:tt) => {
        concat!(
            sched!($tmp, $w, $w1, $w4, $w5, $w7),
            sched!($tmp, b!($w), b!($w1), b!($w4), b!($w5), b!($w7)),
        )
    };
}

/// The 80 rounds of a block, from its byte-swapped words in v16-v23 and the
/// first two constants in v0. The state starts in v24-v27 and ends in v29,
/// v26, v28 and v24. `$step` and `$sched` are [`step!`] and [`sched!`] or
/// their two-state forms.
macro_rules! rounds {
    ($step:ident, $sched:ident, $tmp:tt) => {
        concat!(
            $step!(28, 24, 25, 26, 27, 29, 16, 0, 1),
            $step!(27, 28, 24, 29, 26, 25, 17, 1, 0),
            $step!(26, 27, 28, 25, 29, 24, 18, 0, 1),
            $step!(29, 26, 27, 24, 25, 28, 19, 1, 0),
            $step!(25, 29, 26, 28, 24, 27, 20, 0, 1),
            $step!(24, 25, 29, 27, 28, 26, 21, 1, 0),
            $step!(28, 24, 25, 26, 27, 29, 22, 0, 1),
            $sched!($tmp, 16, 17, 20, 21, 23),
            $step!(27, 28, 24, 29, 26, 25, 23, 1, 0),
            $sched!($tmp, 17, 18, 21, 22, 16),
            $step!(26, 27, 28, 25, 29, 24, 16, 0, 1),
            $sched!($tmp, 18, 19, 22, 23, 17),
            $step!(29, 26, 27, 24, 25, 28, 17, 1, 0),
            $sched!($tmp, 19, 20, 23, 16, 18),
            $step!(25, 29, 26, 28, 24, 27, 18, 0, 1),
            $sched!($tmp, 20, 21, 16, 17, 19),
            $step!(24, 25, 29, 27, 28, 26, 19, 1, 0),
            $sched!($tmp, 21, 22, 17, 18, 20),
            $step!(28, 24, 25, 26, 27, 29, 20, 0, 1),
            $sched!($tmp, 22, 23, 18, 19, 21),
            $step!(27, 28, 24, 29, 26, 25, 21, 1, 0),
            $sched!($tmp, 23, 16, 19, 20, 22),
            $step!(26, 27, 28, 25, 29, 24, 22, 0, 1),
            $sched!($tmp, 16, 17, 20, 21, 23),
            $step!(29, 26, 27, 24, 25, 28, 23, 1, 0),
            $sched!($tmp, 17, 18, 21, 22, 16),
            $step!(25, 29, 26, 28, 24, 27, 16, 0, 1),
            $sched!($tmp, 18, 19, 22, 23, 17),
            $step!(24, 25, 29, 27, 28, 26, 17, 1, 0),
            $sched!($tmp, 19, 20, 23, 16, 18),
            $step!(28, 24, 25, 26, 27, 29, 18, 0, 1),
            $sched!($tmp, 20, 21, 16, 17, 19),
            $step!(27, 28, 24, 29, 26, 25, 19, 1, 0),
            $sched!($tmp, 21, 22, 17, 18, 20),
            $step!(26, 27, 28, 25, 29, 24, 20, 0, 1),
            $sched!($tmp, 22, 23, 18, 19, 21),
            $step!(29, 26, 27, 24, 25, 28, 21, 1, 0),
            $sched!($tmp, 23, 16, 19, 20, 22),
            $step!(25, 29, 26, 28, 24, 27, 22, 0, 1),
            $sched!($tmp, 16, 17, 20, 21, 23),
            $step!(24, 25, 29, 27, 28, 26, 23, 1, 0),
            $sched!($tmp, 17, 18, 21, 22, 16),
            $step!(28, 24, 25, 26, 27, 29, 16, 0, 1),
            $sched!($tmp, 18, 19, 22, 23, 17),
            $step!(27, 28, 24, 29, 26, 25, 17, 1, 0),
            $sched!($tmp, 19, 20, 23, 16, 18),
            $step!(26, 27, 28, 25, 29, 24, 18, 0, 1),
            $sched!($tmp, 20, 21, 16, 17, 19),
            $step!(29, 26, 27, 24, 25, 28, 19, 1, 0),
            $sched!($tmp, 21, 22, 17, 18, 20),
            $step!(25, 29, 26, 28, 24, 27, 20, 0, 1),
            $sched!($tmp, 22, 23, 18, 19, 21),
            $step!(24, 25, 29, 27, 28, 26, 21, 1, 0),
            $sched!($tmp, 23, 16, 19, 20, 22),
            $step!(28, 24, 25, 26, 27, 29, 22, 0, 1),
            $sched!($tmp, 16, 17, 20, 21, 23),
            $step!(27, 28, 24, 29, 26, 25, 23, 1, 0),
            $sched!($tmp, 17, 18, 21, 22, 16),
            $step!(26, 27, 28, 25, 29, 24, 16, 0, 1),
            $sched!($tmp, 18, 19, 22, 23, 17),
            $step!(29, 26, 27, 24, 25, 28, 17, 1, 0),
            $sched!($tmp, 19, 20, 23, 16, 18),
            $step!(25, 29, 26, 28, 24, 27, 18, 0, 1),
            $sched!($tmp, 20, 21, 16, 17, 19),
            $step!(24, 25, 29, 27, 28, 26, 19, 1, 0),
            $sched!($tmp, 21, 22, 17, 18, 20),
            $step!(28, 24, 25, 26, 27, 29, 20, 0, 1),
            $sched!($tmp, 22, 23, 18, 19, 21),
            $step!(27, 28, 24, 29, 26, 25, 21, 1, 0),
            $sched!($tmp, 23, 16, 19, 20, 22),
            $step!(26, 27, 28, 25, 29, 24, 22, 0, 1),
            $step!(29, 26, 27, 24, 25, 28, 23, 1),
        )
    };
}

/// Compresses one block into each of two independent states, the two
/// round sequences interleaved instruction by instruction.
///
/// A single block's 80 rounds are a dependency chain on the `sha512h`
/// unit (~290 cycles), and one block's ~450 instructions fill the
/// out-of-order window, so two consecutive single-block `compress` calls
/// do not overlap; interleaved, the second chain runs in the first one's
/// latency gaps. Used for the two HMAC key blocks. State A keeps
/// `compress`'s registers (v24-v29, schedule v16-v23); state B uses
/// v30, v31, v3, v6, v7, v8 and schedule v9-v15, v2; the round constants
/// (v0/v1) and `ext` temporaries (v4/v5) are shared.
/// `test_compress2_matches_compress` checks it against `compress` on random
/// block pairs.
#[target_feature(enable = "sha3")]
fn compress2_unchecked(
    state_a: &mut [u64; 8],
    block_a: &[u8; 128],
    state_b: &mut [u64; 8],
    block_b: &[u8; 128],
) {
    // SAFETY: the block reads the two 128-byte blocks and `K64` (640
    // bytes, through `x3`), and reads and writes the two 64-byte states;
    // all pointers come from references of exactly those sizes. Every
    // vector register and `x3` is declared clobbered; no stack is used.
    unsafe {
        core::arch::asm!(
            "ldp q24, q25, [{sta}]",
            "ldp q26, q27, [{sta}, #32]",
            "ldp q30, q31, [{stb}]",
            "ldp q3, q6, [{stb}, #32]",
            "ldp q16, q17, [{ba}]",
            "ldp q18, q19, [{ba}, #32]",
            "ldp q20, q21, [{ba}, #64]",
            "ldp q22, q23, [{ba}, #96]",
            "ldp q9, q10, [{bb}]",
            "ldp q11, q12, [{bb}, #32]",
            "ldp q13, q14, [{bb}, #64]",
            "ldp q15, q2, [{bb}, #96]",
            "mov x3, {k}",
            "rev64 v16.16b, v16.16b",
            "rev64 v17.16b, v17.16b",
            "rev64 v18.16b, v18.16b",
            "rev64 v19.16b, v19.16b",
            "rev64 v20.16b, v20.16b",
            "rev64 v21.16b, v21.16b",
            "rev64 v22.16b, v22.16b",
            "rev64 v23.16b, v23.16b",
            "rev64 v9.16b, v9.16b",
            "rev64 v10.16b, v10.16b",
            "rev64 v11.16b, v11.16b",
            "rev64 v12.16b, v12.16b",
            "rev64 v13.16b, v13.16b",
            "rev64 v14.16b, v14.16b",
            "rev64 v15.16b, v15.16b",
            "rev64 v2.16b, v2.16b",
            "ld1 {{v0.2d}}, [x3], #16",
            rounds!(step2, sched2, 4),
            // Feed-forward: the states as loaded at the top.
            "ldp q16, q17, [{sta}]",
            "ldp q18, q19, [{sta}, #32]",
            "add v29.2d, v29.2d, v16.2d",
            "add v26.2d, v26.2d, v17.2d",
            "add v28.2d, v28.2d, v18.2d",
            "add v24.2d, v24.2d, v19.2d",
            "stp q29, q26, [{sta}]",
            "stp q28, q24, [{sta}, #32]",
            "ldp q20, q21, [{stb}]",
            "ldp q22, q23, [{stb}, #32]",
            "add v8.2d, v8.2d, v20.2d",
            "add v3.2d, v3.2d, v21.2d",
            "add v7.2d, v7.2d, v22.2d",
            "add v30.2d, v30.2d, v23.2d",
            "stp q8, q3, [{stb}]",
            "stp q7, q30, [{stb}, #32]",
            sta = in(reg) state_a.as_mut_ptr(),
            stb = in(reg) state_b.as_mut_ptr(),
            ba = in(reg) block_a.as_ptr(),
            bb = in(reg) block_b.as_ptr(),
            k = in(reg) K64.as_ptr(),
            out("x3") _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _,
            out("v5") _, out("v6") _, out("v7") _, out("v8") _, out("v9") _,
            out("v10") _, out("v11") _, out("v12") _, out("v13") _, out("v14") _,
            out("v15") _, out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _, out("v24") _,
            out("v25") _, out("v26") _, out("v27") _, out("v28") _, out("v29") _,
            out("v30") _, out("v31") _,
            options(nostack),
        );
    }
}

/// [`compress2_unchecked`], safe to call with a [`Sha3`] token.
#[inline(always)]
pub(super) fn compress2(
    _: Sha3,
    state_a: &mut [u64; 8],
    block_a: &[u8; 128],
    state_b: &mut [u64; 8],
    block_b: &[u8; 128],
) {
    // SAFETY: a `Sha3` token exists only after detection of `sha3`,
    // the feature the compression is compiled for.
    unsafe { compress2_unchecked(state_a, block_a, state_b, block_b) }
}

/// Compresses `blocks` into `state` using the `sha3` extension's SHA-512
/// instructions.
#[target_feature(enable = "sha3")]
fn compress_unchecked(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    if blocks.is_empty() {
        return;
    }
    // SAFETY: `state` is a valid 64-byte in/out buffer and `blocks` holds
    // `blocks.len()` readable 128-byte blocks; the loop reads exactly those
    // bytes and `K64` (640 bytes) through `x3`, and `state` is read before
    // the loop and written after it (the chaining value stays in `v24..v27`
    // between blocks). Only the declared registers and the two
    // pointer/counter operands are written; the block touches no stack.
    unsafe {
        core::arch::asm!(
            "ld1 {{v24.2d, v25.2d, v26.2d, v27.2d}}, [{st}]",
            "2:",
            // The state as it enters the block, for the feed-forward.
            "mov v30.16b, v24.16b",
            "mov v31.16b, v25.16b",
            "mov v6.16b, v26.16b",
            "mov v7.16b, v27.16b",
            "ld1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [{blk}], #64",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{blk}], #64",
            "mov x3, {k}",
            "rev64 v16.16b, v16.16b",
            "rev64 v17.16b, v17.16b",
            "rev64 v18.16b, v18.16b",
            "rev64 v19.16b, v19.16b",
            "rev64 v20.16b, v20.16b",
            "rev64 v21.16b, v21.16b",
            "rev64 v22.16b, v22.16b",
            "rev64 v23.16b, v23.16b",
            "ld1 {{v0.2d}}, [x3], #16",
            rounds!(step, sched, 2),
            // Feed-forward, back into the roles the next block starts from
            // (`v27` first: it reads the old `v24`, `v25` before `v26`).
            "add v27.2d, v24.2d, v7.2d",
            "add v24.2d, v29.2d, v30.2d",
            "add v25.2d, v26.2d, v31.2d",
            "add v26.2d, v28.2d, v6.2d",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "st1 {{v24.2d, v25.2d, v26.2d, v27.2d}}, [{st}]",
            st = in(reg) state.as_mut_ptr(),
            blk = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) blocks.len() => _,
            k = in(reg) K64.as_ptr(),
            out("x3") _,
            out("v0") _, out("v1") _, out("v2") _, out("v4") _, out("v5") _,
            out("v6") _, out("v7") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        );
    }
}

/// [`compress_unchecked`], safe to call with a [`Sha3`] token.
#[inline(always)]
pub(super) fn compress(_: Sha3, state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    // SAFETY: a `Sha3` token exists only after detection of `sha3`,
    // the feature the compression is compiled for.
    unsafe { compress_unchecked(state, blocks) }
}
