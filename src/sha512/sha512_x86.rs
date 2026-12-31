//! The portable SHA-512 compression compiled with BMI1 and BMI2, whose `andn`
//! and `rorx` (a rotation into another register) serve the choice and sigma
//! functions.

use super::BLOCK_BYTES;
use crate::sha2::sha2_soft;
use crate::x86::Bmi;

/// [`sha2_soft::compress512`] with BMI1 and BMI2.
#[target_feature(enable = "bmi1,bmi2")]
fn compress_unchecked(state: &mut [u64; 8], blocks: &[[u8; BLOCK_BYTES]]) {
    sha2_soft::compress512_inline(state, blocks);
}

/// [`compress_unchecked`], safe to call with a [`Bmi`] token.
#[inline(always)]
pub(super) fn compress(_: Bmi, state: &mut [u64; 8], blocks: &[[u8; BLOCK_BYTES]]) {
    // SAFETY: a `Bmi` token exists only after detection of `bmi1` and
    // `bmi2`, the features the kernel is compiled for.
    unsafe { compress_unchecked(state, blocks) }
}
