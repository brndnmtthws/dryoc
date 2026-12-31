//! Portable scalar Keccak-p\[1600\]: the single-state permutation everywhere
//! but AArch64, which has rotated-operand instructions to use
//! (`keccak_scalar_aarch64.rs`), and x86-64 with AVX-512VL. On x86-64 with
//! BMI1 and BMI2, `keccak_bmi_x86_64.rs` compiles it with those features.
//!
//! A round writes its result to new lanes, one plane of five at a time, so
//! only `theta`'s five offsets and one plane of rotated lanes are live beside
//! the two states. The lanes are locals, so they live in registers and
//! compiler spill slots, which Rust cannot reliably wipe; wiping them would
//! only force them into memory. Control flow and memory access are
//! independent of the state.

use super::{RHO, round_constants};

/// One Keccak-p\[1600\] round with round constant `rc`.
#[inline(always)]
fn round(a: &[u64; 25], rc: u64) -> [u64; 25] {
    // theta: the column parities `c`, then `d[x] = c[x - 1] ^ (c[x + 1] <<<
    // 1)`.
    let mut c = [0; 5];
    unroll5!(X, {
        c[X] = a[X] ^ a[X + 5] ^ a[X + 10] ^ a[X + 15] ^ a[X + 20];
    });
    let mut d = [0; 5];
    unroll5!(X, {
        d[X] = c[(X + 4) % 5] ^ c[(X + 1) % 5].rotate_left(1);
    });
    let mut out = [0; 25];
    unroll5!(Y, {
        // theta's XOR of `d`, rho and pi: lane `(x, y)` of the output plane
        // comes from `(x + 3y, x)`.
        let mut b = [0; 5];
        unroll5!(X, {
            const FROM: usize = (X + 3 * Y) % 5 + 5 * X;
            b[X] = (a[FROM] ^ d[FROM % 5]).rotate_left(RHO[FROM]);
        });
        // chi.
        unroll5!(X, {
            out[X + 5 * Y] = b[X] ^ (!b[(X + 1) % 5] & b[(X + 2) % 5]);
        });
        if Y == 0 {
            // iota, here rather than after the last plane because that takes
            // 2% less time on Zen 3.
            out[0] ^= rc;
        }
    });
    out
}

/// Keccak-p[1600, `ROUNDS`] on one state, in place.
pub(super) fn permute<const ROUNDS: usize>(state: &mut [u64; 25]) {
    permute_inline::<ROUNDS>(state);
}

/// [`permute`], for callers that enable target features.
#[inline(always)]
pub(super) fn permute_inline<const ROUNDS: usize>(state: &mut [u64; 25]) {
    const { assert!(ROUNDS.is_multiple_of(2)) };
    let mut a = *state;
    // Two rounds per iteration, so the lanes need not return to the same
    // registers and spill slots after each one.
    for &[rc0, rc1] in const { round_constants::<ROUNDS>().as_chunks::<2>().0 } {
        a = round(&round(&a, rc0), rc1);
    }
    *state = a;
}
