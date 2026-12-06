//! Four-way radix-2^51 arithmetic for the Montgomery ladder. Each vector
//! holds one limb from each of four independent field elements in lanes 0–3.
//! The coordinates stay packed across steps; only (X, Z) is extracted for
//! the last three doublings and inversion.

use core::arch::x86_64::{
    _mm_cvtsi128_si64, _mm_extract_epi64, _mm512_add_epi64, _mm512_and_si512,
    _mm512_castsi512_si128, _mm512_madd52hi_epu64, _mm512_madd52lo_epu64, _mm512_mask_blend_epi64,
    _mm512_mask_permutex_epi64, _mm512_mask_sub_epi64, _mm512_maskz_permutex_epi64,
    _mm512_permutex_epi64, _mm512_set1_epi64, _mm512_setr_epi64, _mm512_setzero_si512,
    _mm512_slli_epi64, _mm512_srli_epi64,
};

use zeroize::Zeroize;

use super::Fe;
use super::ifma::{MASK51, carry, column, limbs, mul_add, perm, times19};
use crate::scalarmult_curve25519::clamp_scalar;
use crate::x86_64::Avx512Ifma;

// For each pair (x, z), form (x + z, x - z). The inputs are weakly
// reduced, so adding 2p before subtracting cannot underflow. One carry
// pass on those sums/differences (limbs below 2^53) gets below 2^52 for IFMA.
macro_rules! add_sub {
    ($v:ident) => {
        carry!(limbs!(i => {
            let x = perm!($v[i]; 0, 0, 2, 2);
            let z = perm!($v[i]; 1, 1, 3, 3);
            let bias = _mm512_set1_epi64((2 * (MASK51 - if i == 0 { 18 } else { 0 })) as i64);
            _mm512_add_epi64(x, _mm512_mask_sub_epi64(z, 0xaa, bias, z))
        }))
    };
}

/// RFC 7748 ladder, with three groups of parallel field products per step.
/// The clamped scalar is wiped; the packed coordinates and arithmetic
/// intermediates are local to the kernel, and only flow through intrinsics
/// and expanded macros. The caller wipes its `(X, Z)` output storage.
#[target_feature(enable = "avx512f,avx512ifma")]
fn ladder_xz_unchecked(n: &[u8; 32], p: &[u8; 32], out: &mut (Fe, Fe)) {
    let mut clamped = *n;
    clamp_scalar(&mut clamped);
    let u = Fe::from_bytes(p); // Ignores the top bit per RFC 7748.
    let x1 = limbs!(i => _mm512_set1_epi64(u.0[i] as i64));
    let mut xz = limbs!(i => {
        let one = i64::from(i == 0);
        _mm512_setr_epi64(one, 0, u.0[i] as i64, one, 0, 0, 0, 0)
    });
    let zero = [_mm512_setzero_si512(); 5];
    let a24 = limbs!(i => _mm512_set1_epi64(if i == 0 { 121666 } else { 0 }));
    let mut swap = 0;
    for t in (3..255).rev() {
        let bit = (clamped[t >> 3] >> (t & 7)) & 1;
        // Swap (X2, Z2) with (X3, Z3) using a mask, never a branch.
        let mask = 0u8.wrapping_sub(swap ^ bit);
        xz = limbs!(i => _mm512_mask_permutex_epi64::<0x4e>(xz[i], mask, xz[i]));
        swap = bit;

        // (A, B, C, D) * (A, B, B, A) = (AA, BB, CB, DA).
        let abcd = add_sub!(xz);
        let abba = limbs!(i => perm!(abcd[i]; 0, 1, 1, 0));
        let abcd = mul_add!(abcd, abba, zero);

        // E = AA - BB, S = CB + DA, D = CB - DA. The sign of D does not
        // matter: it is squared. Include the BB addend in the same multiply.
        // (AA, E, S, D) * (BB, 121666, S, D) + (0, BB, 0, 0)
        // = (X2, BB + 121666 E, X3, D^2).
        let esd = add_sub!(abcd);
        let legs = limbs!(i => _mm512_mask_blend_epi64(0x11, esd[i], abcd[i]));
        let rhs = limbs!(i => {
            let bb = perm!(abcd[i]; 1, 1, 1, 1);
            let bba24 = _mm512_mask_blend_epi64(0x22, bb, a24[i]);
            _mm512_mask_blend_epi64(0xcc, bba24, legs[i])
        });
        let acc = limbs!(i => _mm512_maskz_permutex_epi64::<0x55>(0x22, abcd[i]));
        let stage = mul_add!(legs, rhs, acc);

        // Z2 = E * (BB + 121666 E), Z3 = D^2 * X1. Retain the even lanes
        // from the previous products as X2 and X3.
        let lhs = limbs!(i => _mm512_mask_blend_epi64(0x22, stage[i], esd[i]));
        let rhs = limbs!(i => _mm512_mask_blend_epi64(0x88, stage[i], x1[i]));
        let zs = mul_add!(lhs, rhs, zero);
        xz = limbs!(i => _mm512_mask_blend_epi64(0xaa, stage[i], zs[i]));
    }
    let mask = 0u8.wrapping_sub(swap);
    xz = limbs!(i => _mm512_mask_permutex_epi64::<0x4e>(xz[i], mask, xz[i]));
    out.0 = Fe(limbs!(i => _mm_cvtsi128_si64(_mm512_castsi512_si128(xz[i])) as u64));
    out.1 = Fe(limbs!(i => _mm_extract_epi64::<1>(_mm512_castsi512_si128(xz[i])) as u64));
    // The three low bits of a clamped scalar are zero, so only the
    // doubling contributes to the final result; the other lanes are dead.
    for _ in 0..3 {
        let aa = out.0.add(&out.1).square();
        let bb = out.0.sub(&out.1).square();
        let e = aa.sub(&bb);
        out.0 = aa.mul(&bb);
        out.1 = e.mul(&e.mul_121666_add(&bb));
    }
    clamped.zeroize();
}

#[inline(always)]
pub(crate) fn ladder_xz(_: Avx512Ifma, n: &[u8; 32], p: &[u8; 32], out: &mut (Fe, Fe)) {
    // SAFETY: the token proves AVX-512F, IFMA and the features they imply.
    unsafe { ladder_xz_unchecked(n, p, out) }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{encode, limbs_to_int};
    use super::{column, *};
    use crate::utils::test_util::XorShift64;

    #[target_feature(enable = "avx512f,avx512ifma")]
    fn products_unchecked(a: &[Fe; 8], b: &[Fe; 8], c: &[Fe; 8]) -> [Fe; 8] {
        macro_rules! pack {
            ($set:ident) => {
                limbs!(i => _mm512_setr_epi64(
                    $set[0].0[i] as i64,
                    $set[1].0[i] as i64,
                    $set[2].0[i] as i64,
                    $set[3].0[i] as i64,
                    $set[4].0[i] as i64,
                    $set[5].0[i] as i64,
                    $set[6].0[i] as i64,
                    $set[7].0[i] as i64,
                ))
            };
        }
        let p = mul_add!(pack!(a), pack!(b), pack!(c));
        let mut out = [Fe::ZERO; 8];
        for (i, v) in p.into_iter().enumerate() {
            let mut words = [0; 8];
            crate::x86_64::store_words512(&mut words, v);
            for (f, word) in out.iter_mut().zip(words) {
                f.0[i] = word;
            }
        }
        out
    }

    #[test]
    fn test_ifma_multiply_add_matches_bigint() {
        let Some(_ifma) = Avx512Ifma::new() else {
            return;
        };
        let max = (1 << 52) - 1;
        let mut rng = XorShift64::new(0x1f83_d9ab_fb41_bd6b);
        let mut element = |i: usize| match i {
            0 => Fe::ZERO,
            1 => Fe::ONE,
            2 => Fe([max; 5]),
            3 => Fe([MASK51; 5]),
            4..=8 => {
                let mut single = Fe::ZERO;
                single.0[i - 4] = max;
                single
            }
            _ => Fe(core::array::from_fn(|_| rng.next_u64() & max)),
        };
        for i in 0..144 {
            let a = core::array::from_fn(|lane| element((i + lane) % 12));
            let b = core::array::from_fn(|lane| element((i / 12 + 2 * lane) % 12));
            let c = core::array::from_fn(|lane| if lane == 0 { Fe([max; 5]) } else { element(11) });
            // SAFETY: the token check above proves the features required by
            // the test kernel.
            let out = unsafe { products_unchecked(&a, &b, &c) };
            for lane in 0..8 {
                let expected =
                    limbs_to_int(&a[lane].0) * limbs_to_int(&b[lane].0) + limbs_to_int(&c[lane].0);
                assert_eq!(
                    out[lane].to_bytes(),
                    encode(&expected),
                    "case {i}, lane {lane}"
                );
                assert!(out[lane].0.iter().all(|&word| word < (1 << 51) + 19));
            }
        }
    }
}
