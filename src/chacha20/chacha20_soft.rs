//! Scalar ChaCha20 block function.
//!
//! The rounds are spelled out with macros so every state index is a
//! compile-time constant and the 16 words stay in registers. On AArch64 the
//! rounds come from the `asm!` block in `chacha20_aarch64`.

/// One ChaCha20 quarter round over the four words `$a, $b, $c, $d` of `$x`.
#[cfg(any(not(target_arch = "aarch64"), target_endian = "little", miri, test))]
macro_rules! quarter_round {
    ($x:ident, $a:literal, $b:literal, $c:literal, $d:literal) => {
        $x[$a] = $x[$a].wrapping_add($x[$b]);
        $x[$d] = ($x[$d] ^ $x[$a]).rotate_left(16);
        $x[$c] = $x[$c].wrapping_add($x[$d]);
        $x[$b] = ($x[$b] ^ $x[$c]).rotate_left(12);
        $x[$a] = $x[$a].wrapping_add($x[$b]);
        $x[$d] = ($x[$d] ^ $x[$a]).rotate_left(8);
        $x[$c] = $x[$c].wrapping_add($x[$d]);
        $x[$b] = ($x[$b] ^ $x[$c]).rotate_left(7);
    };
}
#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
pub(super) use quarter_round;

/// One ChaCha20 double round (a column round followed by a diagonal round).
#[cfg(any(not(target_arch = "aarch64"), miri, test))]
#[inline(always)]
pub(super) fn double_round(x: &mut [u32; 16]) {
    super::chacha20_double_round!(quarter_round, x);
}

/// Applies the 20 ChaCha rounds (10 double rounds) to `x` in place, without
/// the final feed-forward addition. `#[inline(always)]`: out of line (x86-64
/// at opt-level `z` and `s`) it took the working copy of the key state
/// through memory.
#[inline(always)]
fn rounds(x: &mut [u32; 16]) {
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    super::chacha20_aarch64::rounds(x);
    #[cfg(any(not(target_arch = "aarch64"), miri))]
    for _ in 0..10 {
        double_round(x);
    }
}

/// The ChaCha20 input for block `counter`: `state` with words 12 and 13
/// replaced by the little-endian halves of the counter.
#[inline(always)]
pub(super) fn block_input(state: &[u32; 16], counter: u64) -> [u32; 16] {
    let mut x = *state;
    x[12] = counter as u32;
    x[13] = (counter >> 32) as u32;
    x
}

/// Computes the ChaCha20 keystream block for `state` with words 12 and 13
/// replaced by the little-endian halves of `counter`, serialising the result
/// into `out`. The working copies only flow through inlined code (the
/// feed-forward is spelled out with [`each_word`](crate::stream::each_word):
/// a `zip` over them was out of line at opt-level `z` and `s` and took their
/// addresses), so they live in registers or compiler spill slots, out of
/// Rust's reach; wiping them would only force them into stack slots. Callers
/// wipe `out`.
pub(crate) fn block(state: &[u32; 16], counter: u64, out: &mut [u8; 64]) {
    let initial = block_input(state, counter);
    let mut x = initial;
    rounds(&mut x);
    let out = out.as_chunks_mut::<4>().0;
    crate::stream::each_word!(I, {
        out[I] = x[I].wrapping_add(initial[I]).to_le_bytes();
    });
}

/// See [`ChaCha20::hchacha20`](super::ChaCha20::hchacha20).
///
/// Loads and stores spelled out: at opt-level `z` and `s` the `zip` length
/// helpers are out of line and got iterators over `x`, which kept the
/// key-loaded state in stack memory nothing wipes.
#[inline]
pub(super) fn hchacha20(
    [c0, c1, c2, c3]: [u32; 4],
    key: &[u8; 32],
    input: &[u8; 16],
    output: &mut [u8; 32],
) {
    let k = key.as_chunks::<4>().0;
    let n = input.as_chunks::<4>().0;
    let mut x = [c0, c1, c2, c3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    x[4] = u32::from_le_bytes(k[0]);
    x[5] = u32::from_le_bytes(k[1]);
    x[6] = u32::from_le_bytes(k[2]);
    x[7] = u32::from_le_bytes(k[3]);
    x[8] = u32::from_le_bytes(k[4]);
    x[9] = u32::from_le_bytes(k[5]);
    x[10] = u32::from_le_bytes(k[6]);
    x[11] = u32::from_le_bytes(k[7]);
    x[12] = u32::from_le_bytes(n[0]);
    x[13] = u32::from_le_bytes(n[1]);
    x[14] = u32::from_le_bytes(n[2]);
    x[15] = u32::from_le_bytes(n[3]);

    rounds(&mut x);

    // Words 0..4 and 12..16 of the permuted state.
    let out = output.as_chunks_mut::<4>().0;
    out[0] = x[0].to_le_bytes();
    out[1] = x[1].to_le_bytes();
    out[2] = x[2].to_le_bytes();
    out[3] = x[3].to_le_bytes();
    out[4] = x[12].to_le_bytes();
    out[5] = x[13].to_le_bytes();
    out[6] = x[14].to_le_bytes();
    out[7] = x[15].to_le_bytes();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_util::XorShift64;

    /// The register-scheduled rounds agree with the portable double rounds.
    #[test]
    fn test_rounds_match_portable() {
        let mut rng = XorShift64::new(0x9e37_79b9_7f4a_7c15);
        for _ in 0..200 {
            let mut x: [u32; 16] = core::array::from_fn(|_| rng.next_u64() as u32);
            let mut expected = x;
            for _ in 0..10 {
                double_round(&mut expected);
            }
            rounds(&mut x);
            assert_eq!(x, expected);
        }
    }
}
