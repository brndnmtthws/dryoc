#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::*;
use crate::test_vectors::{bytes, field, records};

macro_rules! acvp_siggen {
    ($test:ident, $params:ty, $file:literal) => {
        #[test]
        fn $test() {
            for record in &records(include_str!($file)) {
                let seed = field::<32>(record, "seed");
                let expected_key = bytes(record, "pk");
                let message = bytes(record, "message");
                let context = bytes(record, "context");
                let random = field::<32>(record, "rnd");
                let expected_signature = bytes(record, "signature");

                for arith in Arith::all() {
                    let mut public_key = [0; <$params>::PK_LEN];
                    let mut private = PrivateKey::zero();
                    <$params>::keygen_with(arith, &seed, &mut public_key, &mut private);
                    assert!(public_key.as_slice() == expected_key, "public key mismatch");

                    let mut signature = [0; <$params>::SIG_LEN];
                    <$params>::sign_with(
                        arith,
                        &private,
                        &message,
                        &context,
                        &random,
                        &mut signature,
                    )
                    .expect("sign");
                    assert!(
                        signature.as_slice() == expected_signature,
                        "signature mismatch"
                    );
                    assert!(<$params>::verify_with(
                        arith,
                        &public_key,
                        &message,
                        &context,
                        &signature,
                    ));
                }
            }
        }
    };
}

acvp_siggen!(
    mldsa65_acvp_siggen,
    MlDsa65,
    "test-vectors/mldsa65_acvp_siggen.txt"
);
acvp_siggen!(
    mldsa87_acvp_siggen,
    MlDsa87,
    "test-vectors/mldsa87_acvp_siggen.txt"
);

#[cfg(feature = "alloc")]
#[test]
fn unrepresentable_matrix_size_returns_allocation_error() {
    assert!(matches!(
        expand_matrix::<7>(Arith::Soft, &[0; 32], usize::MAX),
        Err(Error::AllocationFailed {
            context: ErrorContext::Signature,
        })
    ));
}

#[test]
fn high_and_low_bits_match_fips204() {
    for value in 0..Q {
        let (high, low) = decompose(value);
        let alpha = 2 * GAMMA2;
        let remainder = value % alpha;
        let expected_low = if remainder > GAMMA2 {
            remainder - alpha
        } else {
            remainder
        };
        let expected = if value - expected_low == Q - 1 {
            (0, expected_low - 1)
        } else {
            ((value - expected_low) / alpha, expected_low)
        };
        assert_eq!((high, low), expected);
    }
}

/// The low parts of the commitment give the same rejections and hints as the
/// definitions, which decompose w - cs2 and w - cs2 + ct0, on and next to
/// every bound.
#[test]
fn hints_match_fips204_definition() {
    use crate::utils::test_util::XorShift64;

    let mut rng = XorShift64::new(0x6d61_6b65_6869_6e74);
    let mut pick = |bounds: &[i32], spread: i32| {
        let bound = bounds[rng.next_u64() as usize % bounds.len()];
        bound + (rng.next_u64() % (2 * spread as u64 + 1)) as i32 - spread
    };
    let (mut kept, mut rejected) = (0, 0);
    for beta in [MlDsa65::BETA, MlDsa87::BETA] {
        for round in 0..4096 {
            let (mut w, mut cs2, mut ct0) = (Poly::zero(), Poly::zero(), Poly::zero());
            for ((w, cs2), ct0) in w.0.iter_mut().zip(&mut cs2.0).zip(&mut ct0.0) {
                // Most rows stay clear of rejections, which are decided by
                // a whole row.
                let reject = round % 4 == 0 && pick(&[0], 128) == 0;
                let digit = pick(&[8], 8);
                let low = if reject {
                    pick(&[beta - GAMMA2, GAMMA2 - beta], 2)
                } else {
                    pick(&[0, 0, 5 + 2 * beta - GAMMA2, GAMMA2 - 2 * beta - 5], 4)
                };
                *cs2 = pick(&[0], beta);
                *w = (digit * 2 * GAMMA2 + low + *cs2).rem_euclid(Q);
                *ct0 = if reject {
                    pick(&[-GAMMA2, 0, GAMMA2], 2)
                } else {
                    let ct0 = pick(&[0, -GAMMA2 - low, GAMMA2 - low], 2);
                    ct0.clamp(1 - GAMMA2, GAMMA2 - 1)
                };
                // `Arith::product` may return the other representative of a
                // large coefficient.
                if ct0.abs() == GAMMA2 && *cs2 > 0 {
                    *ct0 = Q / 3;
                }
            }
            let mut expected = [0; N];
            let mut reject = false;
            for (((hint, &w), &cs2), &ct0) in expected.iter_mut().zip(&w.0).zip(&cs2.0).zip(&ct0.0)
            {
                let r = (w - cs2).rem_euclid(Q);
                let (high, low) = decompose(r);
                reject |= low.abs() >= GAMMA2 - beta || ct0.abs() >= GAMMA2;
                *hint = u8::from(high != decompose((r + ct0).rem_euclid(Q)).0);
            }
            for arith in Arith::all() {
                let mut hints = [0; N];
                let mut packed = [0; HIGH_POLY_BYTES];
                let mut low = Poly::zero();
                low.0 = w.0;
                let (row_reject, weight) = arith.vectorize(|| {
                    split_commitment(&mut packed, &mut hints, &mut low);
                    make_hints(&mut hints, &low, &cs2, &ct0, beta)
                });
                for (i, &w) in w.0.iter().enumerate() {
                    let digit = i32::from(packed[i / 2] >> (4 * (i % 2)) & 15);
                    assert_eq!(digit, decompose(w).0);
                }
                assert_eq!(row_reject, -i32::from(reject));
                if !reject {
                    assert_eq!(hints, expected);
                    assert_eq!(weight, expected.iter().map(|&x| i32::from(x)).sum::<i32>());
                }
            }
            if reject {
                rejected += 1;
            } else {
                assert!(expected.contains(&1));
                kept += 1;
            }
        }
    }
    assert!(kept > 1000 && rejected > 1000);
}

#[test]
fn hint_decoder_rejects_noncanonical_encodings() {
    assert!(unpack_hints::<2>(&[1, 4, 4, 0], &[2, 3]).is_some());
    assert!(unpack_hints::<2>(&[1, 4, 4, 0], &[1, 3]).is_none());
    assert!(unpack_hints::<2>(&[4, 1, 0, 0], &[2, 2]).is_none());
    assert!(unpack_hints::<2>(&[1, 4, 0, 0], &[2, 1]).is_none());
    assert!(unpack_hints::<2>(&[1, 4, 0, 0], &[2, 5]).is_none());
    assert!(unpack_hints::<2>(&[1, 4, 0, 1], &[2, 2]).is_none());
}

#[test]
fn response_decoder_enforces_strict_norm_bound() {
    type Decode = fn(Arith, &mut Poly, &[u8; RESPONSE_POLY_BYTES]) -> bool;
    for (beta, decode) in [
        (196, MlDsa65::decode_response as Decode),
        (120, MlDsa87::decode_response),
    ] {
        let bound = GAMMA1 - beta;
        for (value, valid) in [
            (-bound, false),
            (-bound + 1, true),
            (bound - 1, true),
            (bound, false),
        ] {
            let mut poly = Poly::zero();
            poly.0[N - 1] = value;
            let mut bytes = [0; RESPONSE_POLY_BYTES];
            pack::<20, 2, 5>(&mut bytes, &poly, |x| GAMMA1 - x);
            for arith in Arith::all() {
                assert_eq!(decode(arith, &mut poly, &bytes), valid);
                if valid {
                    assert_eq!(poly.0[N - 1], nonnegative(value));
                }
            }
        }
    }
}
