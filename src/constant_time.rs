//! Constant-time comparison and selection.
//!
//! Comparisons return either a `bool`, once the result is public
//! ([`ct_eq_bytes`], [`verify_ct`]), or a mask that is all ones or zero
//! ([`ct_eq_u64`], [`ct_mask`], [`ct_masks`]), for selecting between secrets as
//! `a ^ (mask & (a ^ b))`. Every mask passes through an optimization barrier,
//! the volatile read in [`opaque_bit`] or [`ct_masks`].

use crate::error::Error;

/// Compares `expected` against `computed` in constant time, returning
/// [`Error::AuthenticationFailed`] on mismatch.
///
/// Shared by the Classic verify paths; every caller compares fixed-size tags
/// or hashes.
pub(crate) fn verify_ct(expected: &[u8], computed: &[u8]) -> Result<(), Error> {
    if ct_eq_bytes(expected, computed) {
        Ok(())
    } else {
        Err(Error::AuthenticationFailed)
    }
}

/// Compares `a` and `b` in constant time, returning `true` when equal.
///
/// The time depends only on the lengths, which are public: slices of different
/// lengths are unequal. Every byte is read and the differences are ORed
/// together before the one test of the total.
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && {
        let diff = a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y));
        ct_eq_u64(u64::from(diff), 0) != 0
    }
}

/// All ones when `a == b` and zero otherwise, in constant time.
///
/// This and the other mask helpers take secrets by value and are always
/// inlined, so that no operand gets an unwiped stack slot when optimizing for
/// size.
#[inline(always)]
pub(crate) fn ct_eq_u64(a: u64, b: u64) -> u64 {
    let diff = a ^ b;
    // Either `diff` or its negation has the top bit set, unless both are 0.
    ct_mask((((diff | diff.wrapping_neg()) >> 63) ^ 1) as u8)
}

/// All ones when `bit` is 1 and zero when it is 0. Selecting with the mask
/// needs no branch, and the compiler cannot add one: [`opaque_bit`] hides that
/// the mask has only two possible values.
#[inline(always)]
pub(crate) fn ct_mask(bit: u8) -> u64 {
    debug_assert!(bit <= 1);
    u64::from(opaque_bit(bit)).wrapping_neg()
}

/// [`ct_mask`] of every word of `bits`, in place: one call of the barrier for
/// code that needs too many masks for a call each. The caller wipes the masks.
#[inline(never)]
pub(crate) fn ct_masks(bits: &mut [u64]) {
    for bit in bits {
        debug_assert!(*bit <= 1);
        // SAFETY: a reference is a valid, aligned pointer to an initialized
        // word.
        *bit = unsafe { core::ptr::read_volatile(bit) }.wrapping_neg();
    }
}

/// Returns `bit` in a way the optimizer cannot see through. This is the
/// barrier of the `subtle` crate: a volatile read in a function that is never
/// inlined. [`core::hint::black_box`] is not a substitute, since its
/// documentation rules out relying on it for cryptography.
#[inline(never)]
fn opaque_bit(bit: u8) -> u8 {
    // SAFETY: `&bit` is a valid, aligned pointer to an initialized local.
    unsafe { core::ptr::read_volatile(&bit) }
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    /// Every pair of bytes, against the ordinary operators.
    #[test]
    fn test_byte_masks_match_operators() {
        let mask = |condition: bool| if condition { u64::MAX } else { 0 };
        assert_eq!([ct_mask(0), ct_mask(1)], [0, u64::MAX]);
        let mut masks = [1, 0, 0, 1, 1];
        ct_masks(&mut masks);
        assert_eq!(masks, [u64::MAX, 0, 0, u64::MAX, u64::MAX]);
        ct_masks(&mut []);
        for a in 0..=u8::MAX {
            // Miri takes too long over all 65,536 pairs.
            for b in (0..=u8::MAX).step_by(if cfg!(miri) { 51 } else { 1 }) {
                assert_eq!(ct_eq_u64(a.into(), b.into()), mask(a == b), "{a} == {b}");
            }
        }
    }

    /// A difference in any single bit is seen, including the ones a narrower
    /// comparison would drop.
    #[test]
    fn test_ct_eq_u64_sees_every_bit() {
        for a in [0, 1, 0x0123_4567_89ab_cdef, 1 << 63, u64::MAX] {
            assert_eq!(ct_eq_u64(a, a), u64::MAX, "{a:#x}");
            for bit in 0..64 {
                assert_eq!(ct_eq_u64(a, a ^ (1 << bit)), 0, "{a:#x} bit {bit}");
            }
        }
    }

    /// A difference in any bit of any byte is seen, two differences do not
    /// cancel, and slices of different lengths are unequal.
    #[test]
    fn test_ct_eq_bytes() {
        let a: [u8; 67] = core::array::from_fn(|i| (i * 7 + 1) as u8);
        // Miri takes too long over the longer slices.
        let lengths: &[usize] = if cfg!(miri) {
            &[0, 1, 9]
        } else {
            &[0, 1, 7, 8, 15, 16, 17, 32, 64, 67]
        };
        for &len in lengths {
            let a = &a[..len];
            let mut b = [0; 67];
            let b = &mut b[..len];
            b.copy_from_slice(a);
            assert!(ct_eq_bytes(a, b), "{len}");
            assert!(verify_ct(a, b).is_ok(), "{len}");
            for i in 0..len {
                for bit in 0..8 {
                    b[i] ^= 1 << bit;
                    assert!(!ct_eq_bytes(a, b), "{len} byte {i} bit {bit}");
                    assert!(matches!(verify_ct(a, b), Err(Error::AuthenticationFailed)));
                    b[i] ^= 1 << bit;
                }
            }
            if let [first, .., last] = b {
                *first ^= 0x80;
                *last ^= 0x80;
                assert!(!ct_eq_bytes(a, b), "{len}");
            }
            if let Some((_, shorter)) = a.split_last() {
                assert!(!ct_eq_bytes(a, shorter), "{len}");
                assert!(!ct_eq_bytes(shorter, a), "{len}");
            }
        }
    }
}
