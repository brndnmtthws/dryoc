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

                for arith in [Arith::Soft, Arith::detect()] {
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
    for (beta, decode) in [
        (
            196,
            MlDsa65::decode_response as fn(&mut Poly, &[u8; RESPONSE_POLY_BYTES]) -> bool,
        ),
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
            assert_eq!(decode(&mut poly, &bytes), valid);
            if valid {
                assert_eq!(poly.0[N - 1], nonnegative(value));
            }
        }
    }
}
