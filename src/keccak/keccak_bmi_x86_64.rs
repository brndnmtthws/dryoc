//! The portable Keccak-p\[1600\] permutation compiled with BMI1 and BMI2:
//! `andn` serves chi and `rorx` rotates into another register.

use super::keccak_soft;
use crate::x86_64::Bmi;

/// [`keccak_soft::permute`] compiled with BMI1 and BMI2.
#[target_feature(enable = "bmi1,bmi2")]
fn permute1_bmi_unchecked<const ROUNDS: usize>(state: &mut [u64; 25]) {
    keccak_soft::permute_inline::<ROUNDS>(state);
}

/// [`permute1_bmi_unchecked`], safe to call with a [`Bmi`] token.
#[inline(always)]
pub(super) fn permute1_bmi<const ROUNDS: usize>(_: Bmi, state: &mut [u64; 25]) {
    // SAFETY: a `Bmi` token exists only after detection of `bmi1` and
    // `bmi2`, the features the kernel is compiled for.
    unsafe { permute1_bmi_unchecked::<ROUNDS>(state) }
}
