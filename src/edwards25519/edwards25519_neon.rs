//! NEON constant-time lookup in a row of the edwards25519 basepoint table:
//! `select_row64_pair` on the four-limb copy of the table that
//! [`super::mul_base`] uses, and `select_row` on the radix-2^51 table (under
//! Miri, and in the tests).
//!
//! Both lookups access all eight entries independently of the digit. The
//! paired lookup selects bytes in NEON registers, not memory.

use core::arch::aarch64::*;

use super::Niels;
#[cfg(any(miri, test))]
use crate::fe25519::Fe;
#[cfg(not(miri))]
use crate::fe25519::Fe64;

/// Constant-time table row lookup into `out`: entry `magnitude - 1` for
/// `magnitude` in `1..=8`, the identity for `0`.
///
/// Compiled only when NEON is a build-time target feature, so it needs no
/// `#[target_feature]` and can be `#[inline(always)]`: inlined into
/// `mul_base` together with the dispatcher, `out` never has its address
/// taken and the selected entry stays in registers and spill slots, which
/// cannot be reliably wiped. Wiping `out` would only force them into memory.
///
/// The nine digit masks are vector compares of the broadcast magnitude, all
/// computed before the merges, which are spelled out: `acc` then never has
/// to survive a call, and nothing is indexed by a loop counter. At
/// opt-level `z` and `s` the former `zip` over `acc` was not unrolled,
/// which kept it in a stack array nothing wipes. The compares replace
/// the barrier in `constant_time::ct_mask`, an out-of-line call per mask that
/// took 7% of a basepoint multiplication and stored the secret magnitude to the
/// stack each time; like the sign mask in `select`, the masks are plain
/// arithmetic with no branch or secret-dependent address.
#[cfg(any(miri, test))]
#[inline(always)]
pub(super) fn select_row(row: &[Niels; 8], magnitude: u8, out: &mut Niels) {
    // SAFETY: this module is compiled only when `neon` is a build-time
    // target feature, so every NEON intrinsic's feature requirement holds
    // wherever this code runs; they operate on values only.
    unsafe {
        let pair = |a: u64, b: u64| vcombine_u64(vcreate_u64(a), vcreate_u64(b));
        let magnitude = vdupq_n_u64(u64::from(magnitude));
        // All ones when `magnitude == $j`, otherwise zero (`cmeq`).
        macro_rules! hit {
            ($j:literal) => {
                vceqq_u64(magnitude, vdupq_n_u64($j))
            };
        }
        let masks = [
            hit!(1),
            hit!(2),
            hit!(3),
            hit!(4),
            hit!(5),
            hit!(6),
            hit!(7),
            hit!(8),
        ];
        let identity = hit!(0);
        // `acc` is never passed by reference either.
        let mut acc = [vdupq_n_u64(0); 8];
        // Merges entry `$j` under `masks[$j]`.
        macro_rules! merge {
            ($j:literal) => {{
                let mask = masks[$j];
                let p = &row[$j].y_plus_x.0;
                let m = &row[$j].y_minus_x.0;
                let d = &row[$j].xy2d.0;
                acc[0] = vorrq_u64(acc[0], vandq_u64(pair(p[0], p[1]), mask));
                acc[1] = vorrq_u64(acc[1], vandq_u64(pair(p[2], p[3]), mask));
                acc[2] = vorrq_u64(acc[2], vandq_u64(pair(m[0], m[1]), mask));
                acc[3] = vorrq_u64(acc[3], vandq_u64(pair(m[2], m[3]), mask));
                acc[4] = vorrq_u64(acc[4], vandq_u64(pair(d[0], d[1]), mask));
                acc[5] = vorrq_u64(acc[5], vandq_u64(pair(d[2], d[3]), mask));
                acc[6] = vorrq_u64(acc[6], vandq_u64(pair(p[4], m[4]), mask));
                acc[7] = vorrq_u64(acc[7], vandq_u64(pair(d[4], 0), mask));
            }};
        }
        merge!(0);
        merge!(1);
        merge!(2);
        merge!(3);
        merge!(4);
        merge!(5);
        merge!(6);
        merge!(7);
        // Digit 0 selects the identity (1, 1, 0): limb 0 of y_plus_x and of
        // y_minus_x are the low halves of acc[0] and acc[2].
        let one = vandq_u64(identity, pair(1, 0));
        acc[0] = vorrq_u64(acc[0], one);
        acc[2] = vorrq_u64(acc[2], one);
        let lo = |v: uint64x2_t| vgetq_lane_u64::<0>(v);
        let hi = |v: uint64x2_t| vgetq_lane_u64::<1>(v);
        *out = Niels {
            y_plus_x: Fe([lo(acc[0]), hi(acc[0]), lo(acc[1]), hi(acc[1]), lo(acc[6])]),
            y_minus_x: Fe([lo(acc[2]), hi(acc[2]), lo(acc[3]), hi(acc[3]), hi(acc[6])]),
            xy2d: Fe([lo(acc[4]), hi(acc[4]), lo(acc[5]), hi(acc[5]), lo(acc[7])]),
        };
    }
}

/// Select the half-scaled odd and even entries. For magnitude zero, TBX
/// supplies 1/2 for both sum coordinates and TBL supplies zero for `xy2d`.
#[cfg(not(miri))]
#[inline(always)]
pub(super) fn select_row64_pair(row: &[[u8; 64]; 12], a: u8, b: u8) -> (Niels<Fe64>, Niels<Fe64>) {
    // SAFETY: NEON is statically enabled. Each four-vector load consumes
    // one complete 64-byte row limb, independent of the selected digits.
    // The other operations access vector registers only.
    unsafe {
        let base = |m: u8| vdup_n_u8(m.wrapping_sub(1).wrapping_mul(8));
        let offsets = vcreate_u8(u64::from_ne_bytes([0, 1, 2, 3, 4, 5, 6, 7]));
        let index = vaddq_u8(vcombine_u8(base(a), base(b)), vcombine_u8(offsets, offsets));
        macro_rules! word {
            ($i:literal) => {
                vreinterpretq_u64_u8(vqtbl4q_u8(vld1q_u8_x4(row[$i].as_ptr()), index))
            };
        }
        // 1/2 mod p = (p + 1)/2 = 2^254 - 9.
        macro_rules! unit_word {
            ($i:literal, $unit:expr) => {
                vreinterpretq_u64_u8(vqtbx4q_u8(
                    vreinterpretq_u8_u64(vdupq_n_u64($unit)),
                    vld1q_u8_x4(row[$i].as_ptr()),
                    index,
                ))
            };
        }
        let (p0, p1) = (unit_word!(0, u64::MAX - 8), unit_word!(1, u64::MAX));
        let (p2, p3) = (unit_word!(2, u64::MAX), unit_word!(3, u64::MAX >> 2));
        let (m0, m1) = (unit_word!(4, u64::MAX - 8), unit_word!(5, u64::MAX));
        let (m2, m3) = (unit_word!(6, u64::MAX), unit_word!(7, u64::MAX >> 2));
        let (d0, d1, d2, d3) = (word!(8), word!(9), word!(10), word!(11));
        let lo = |v: uint64x2_t| vgetq_lane_u64::<0>(v);
        let hi = |v: uint64x2_t| vgetq_lane_u64::<1>(v);
        // Spelled out rather than a closure building one `Niels`: a closure
        // may stay out of line and return the entry through a stack slot.
        (
            Niels {
                y_plus_x: Fe64([lo(p0), lo(p1), lo(p2), lo(p3)]),
                y_minus_x: Fe64([lo(m0), lo(m1), lo(m2), lo(m3)]),
                xy2d: Fe64([lo(d0), lo(d1), lo(d2), lo(d3)]),
            },
            Niels {
                y_plus_x: Fe64([hi(p0), hi(p1), hi(p2), hi(p3)]),
                y_minus_x: Fe64([hi(m0), hi(m1), hi(m2), hi(m3)]),
                xy2d: Fe64([hi(d0), hi(d1), hi(d2), hi(d3)]),
            },
        )
    }
}
