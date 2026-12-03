#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::*;
use crate::test_vectors::{bytes, field, records};

#[test]
fn acvp_keygen() {
    let cases = records(include_str!("../test-vectors/shake_128s_acvp_keygen.txt"));
    assert_eq!(cases.len(), 3);
    for case in cases {
        let key = KeyPair::generate_with(|seed| {
            seed[..N].copy_from_slice(&field::<N>(&case, "skSeed"));
            seed[N..2 * N].copy_from_slice(&field::<N>(&case, "skPrf"));
            seed[2 * N..].copy_from_slice(&field::<N>(&case, "pkSeed"));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            key.public_key().as_array(),
            &field::<PUBLIC_KEY_BYTES>(&case, "pk"),
            "tcId {}",
            case["tcId"]
        );
        assert_eq!(
            key.as_secret_key_bytes(),
            &field::<SECRET_KEY_BYTES>(&case, "sk"),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn acvp_hedged_pure_siggen() {
    let cases = records(include_str!("../test-vectors/shake_128s_acvp_siggen.txt"));
    assert_eq!(cases.len(), 3);
    for case in cases {
        let key = KeyPair::from_secret_key_bytes(&field::<SECRET_KEY_BYTES>(&case, "sk")).unwrap();
        let message = bytes(&case, "message");
        let context = bytes(&case, "context");
        let mut signature = [0; SIGNATURE_BYTES];
        key.sign_with(&mut signature, &message, &context, |randomness| {
            randomness.copy_from_slice(&field::<N>(&case, "additionalRandomness"));
            Ok(())
        })
        .unwrap();
        assert!(
            signature == field::<SIGNATURE_BYTES>(&case, "signature"),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn acvp_pure_sigver() {
    let cases = records(include_str!("../test-vectors/shake_128s_acvp_sigver.txt"));
    assert_eq!(cases.len(), 8);
    for case in cases {
        let result = verify(
            &PublicKey::from(field::<PUBLIC_KEY_BYTES>(&case, "pk")),
            &bytes(&case, "message"),
            &bytes(&case, "context"),
            &bytes(&case, "signature"),
        );
        assert_eq!(
            result.is_ok(),
            case["testPassed"].parse::<bool>().unwrap(),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn rng_failure() {
    let fail = |output: &mut [u8]| {
        output[0] = 1;
        Err(Error::RandomnessUnavailable)
    };
    assert!(matches!(
        KeyPair::generate_with(fail),
        Err(Error::RandomnessUnavailable)
    ));

    let key = KeyPair(StackByteArray::default());
    let mut signature = [0xa5; SIGNATURE_BYTES];
    assert!(matches!(
        key.sign_with(&mut signature, b"message", b"ctx", fail),
        Err(Error::RandomnessUnavailable)
    ));
    assert!(signature.iter().all(|&byte| byte == 0xa5));
}
