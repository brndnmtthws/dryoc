//! Which X25519 and Ed25519 APIs are deprecated.
//!
//! Calls that create boxes, session keys, signatures or random key pairs are
//! deprecated. Calls that read existing data are not, and neither is the
//! Classic API, which exists for libsodium compatibility.
//!
//! The compiler checks both halves: `deny(deprecated)` rejects this file if
//! reading becomes deprecated, and each `expect(deprecated)` rejects it if the
//! call below it stops being deprecated.
#![deny(deprecated, unfulfilled_lint_expectations)]

use dryoc::classic::crypto_box::{
    crypto_box_beforenm, crypto_box_keypair, crypto_box_seed_keypair,
};
use dryoc::classic::crypto_kx::{crypto_kx_client_session_keys, crypto_kx_server_session_keys};
use dryoc::classic::crypto_sign::{
    crypto_sign_detached, crypto_sign_final_create, crypto_sign_init, crypto_sign_keypair,
    crypto_sign_seed_keypair, crypto_sign_update, crypto_sign_verify_detached,
};
use dryoc::constants::CRYPTO_SIGN_BYTES;
use dryoc::keypair::{self, StackKeyPair};
use dryoc::kx::StackSession;
use dryoc::precalc::PrecalcSecretKey;
use dryoc::sign::{self, Ed25519phSigner, Signature, SignedMessage, StackSigningKeyPair};
use dryoc::types::ByteArray;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const MESSAGE: [u8; 14] = *b"kept for years";

/// The stored X25519 key pairs of Alice (`1`) and Bob (`2`).
fn x25519(seed: u8) -> ([u8; 32], [u8; 32]) {
    crypto_box_seed_keypair(&[seed; 32])
}

#[test]
fn loading_keys_is_not_deprecated() {
    let (alice_pk, alice_sk) = x25519(1);
    let (bob_pk, bob_sk) = x25519(2);
    let bob = StackKeyPair::from_seed(&[2; 32]);
    assert_eq!(StackKeyPair::from_secret_key(bob_sk.into()), bob);
    assert_eq!(
        StackKeyPair::from_slices(&bob_pk, &bob_sk).expect("keys"),
        bob
    );
    assert!(keypair::is_valid_public_key(&bob_pk));

    let shared = crypto_box_beforenm(&alice_pk, &bob_sk).expect("shared key");
    let precalculated = bob.precalculate(&alice_pk).expect("shared key");
    assert_eq!(precalculated.as_array(), &shared);
    assert!(
        PrecalcSecretKey::precalculate(&bob_pk, &alice_sk).expect("shared key") == precalculated
    );

    let (public_key, secret_key) = crypto_sign_seed_keypair(&[3; 32]);
    let signer = StackSigningKeyPair::from_seed(&[3; 32]);
    assert_eq!(
        StackSigningKeyPair::from_secret_key(secret_key.into()),
        signer
    );
    assert_eq!(
        StackSigningKeyPair::from_slices(&public_key, &secret_key).expect("keys"),
        signer
    );
    assert!(sign::is_valid_public_key(&public_key));
    assert_eq!(signer.to_seed::<sign::Seed>().as_array(), &[3; 32]);
    assert_eq!(
        signer.to_public_key::<sign::PublicKey>().as_array(),
        &public_key
    );
}

#[test]
fn verifying_signatures_is_not_deprecated() {
    let (public_key, secret_key) = crypto_sign_seed_keypair(&[3; 32]);
    let mut signature = [0u8; CRYPTO_SIGN_BYTES];
    crypto_sign_detached(&mut signature, &MESSAGE, &secret_key).expect("sign");
    SignedMessage::from_parts(Signature::from(signature), MESSAGE)
        .verify(&public_key)
        .expect("verify");

    #[cfg(feature = "alloc")]
    {
        let combined = [&signature[..], &MESSAGE].concat();
        let signed = sign::VecSignedMessage::from_bytes(&combined).expect("signed message");
        signed.verify(&public_key).expect("verify");
    }

    let mut state = crypto_sign_init();
    crypto_sign_update(&mut state, &MESSAGE);
    crypto_sign_final_create(state, &mut signature, &secret_key).expect("sign");
    let mut verifier = Ed25519phSigner::new();
    verifier.update(&MESSAGE);
    verifier.verify(&signature, &public_key).expect("verify");
}

#[cfg(feature = "alloc")]
#[test]
fn opening_boxes_is_not_deprecated() {
    use dryoc::classic::crypto_box::{crypto_box_easy, crypto_box_seal};
    use dryoc::constants::{CRYPTO_BOX_MACBYTES, CRYPTO_BOX_SEALBYTES};
    use dryoc::dryocbox::VecBox;

    let (alice_pk, alice_sk) = x25519(1);
    let (bob_pk, bob_sk) = x25519(2);
    let bob = StackKeyPair::from_slices(&bob_pk, &bob_sk).expect("keys");
    let nonce = [4u8; 24];

    let mut stored = [0u8; MESSAGE.len() + CRYPTO_BOX_MACBYTES];
    crypto_box_easy(&mut stored, &MESSAGE, &nonce, &bob_pk, &alice_sk).expect("encrypt");
    let boxed = VecBox::from_bytes(&stored).expect("box");
    let shared = bob.precalculate(&alice_pk).expect("shared key");
    for opened in [
        boxed.decrypt(&nonce, &alice_pk, &bob_sk),
        boxed.decrypt_to_vec(&nonce, &alice_pk, &bob_sk),
        boxed.precalc_decrypt(&nonce, &shared),
        boxed.precalc_decrypt_to_vec(&nonce, &shared),
    ] {
        assert_eq!(opened.expect("decrypt"), MESSAGE);
    }

    let mut stored = [0u8; MESSAGE.len() + CRYPTO_BOX_SEALBYTES];
    crypto_box_seal(&mut stored, &MESSAGE, &bob_pk).expect("seal");
    let sealed = VecBox::from_sealed_bytes(&stored).expect("sealed box");
    for opened in [sealed.open(&bob), sealed.open_to_vec(&bob)] {
        assert_eq!(opened.expect("open"), MESSAGE);
    }
}

#[test]
fn generating_key_pairs_is_deprecated() {
    #[expect(deprecated)]
    let pair = StackKeyPair::generate();
    assert_eq!(StackKeyPair::from_secret_key(pair.secret_key.clone()), pair);
    #[expect(deprecated)]
    let signer = StackSigningKeyPair::generate();
    signer.validate().expect("consistent keys");

    // The Classic equivalents are not.
    let (public_key, secret_key) = crypto_box_keypair();
    let pair = StackKeyPair::from_secret_key(secret_key.into());
    assert_eq!(pair.public_key.as_array(), &public_key);
    let (public_key, secret_key) = crypto_sign_keypair();
    StackSigningKeyPair::from_slices(&public_key, &secret_key).expect("consistent keys");
}

#[cfg(all(feature = "protected", any(unix, windows)))]
#[test]
fn generating_locked_key_pairs_is_deprecated() {
    use dryoc::dryocbox::protected::{LockedKeyPair, LockedROKeyPair};
    use dryoc::sign::protected::{LockedROSigningKeyPair, LockedSigningKeyPair};

    #[expect(deprecated)]
    let pair = LockedKeyPair::generate_locked_keypair();
    assert!(keypair::is_valid_public_key(
        &pair.expect("keys").public_key
    ));
    #[expect(deprecated)]
    let pair = LockedROKeyPair::generate_readonly_locked_keypair();
    assert!(keypair::is_valid_public_key(
        &pair.expect("keys").public_key
    ));
    #[expect(deprecated)]
    let signer = LockedSigningKeyPair::generate_locked_keypair();
    signer.expect("keys").validate().expect("consistent keys");
    #[expect(deprecated)]
    let signer = LockedROSigningKeyPair::generate_readonly_locked_keypair();
    signer.expect("keys").validate().expect("consistent keys");
}

/// The deprecated calls still produce what the Classic API does.
#[test]
fn deriving_session_keys_is_deprecated() {
    let (client, server) = (
        StackKeyPair::from_seed(&[1; 32]),
        StackKeyPair::from_seed(&[2; 32]),
    );
    let (client_pk, client_sk) = x25519(1);
    let (server_pk, server_sk) = x25519(2);
    let (mut rx, mut tx) = ([0u8; 32], [0u8; 32]);

    #[expect(deprecated)]
    let session = StackSession::new_client(&client, &server.public_key).expect("session");
    crypto_kx_client_session_keys(&mut rx, &mut tx, &client_pk, &client_sk, &server_pk)
        .expect("session");
    assert_eq!((session.rx_as_array(), session.tx_as_array()), (&rx, &tx));

    #[expect(deprecated)]
    let session = StackSession::new_server(&server, &client.public_key).expect("session");
    crypto_kx_server_session_keys(&mut rx, &mut tx, &server_pk, &server_sk, &client_pk)
        .expect("session");
    assert_eq!((session.rx_as_array(), session.tx_as_array()), (&rx, &tx));
}

#[test]
fn signing_is_deprecated() {
    let signer = StackSigningKeyPair::from_seed(&[3; 32]);
    let (public_key, secret_key) = crypto_sign_seed_keypair(&[3; 32]);
    let mut expected = [0u8; CRYPTO_SIGN_BYTES];
    crypto_sign_detached(&mut expected, &MESSAGE, &secret_key).expect("sign");
    crypto_sign_verify_detached(&expected, &MESSAGE, &public_key).expect("verify");

    #[expect(deprecated)]
    let signed = signer.sign::<Signature, _>(MESSAGE);
    assert_eq!(signed.signature().as_array(), &expected);
    #[cfg(feature = "alloc")]
    {
        #[expect(deprecated)]
        let signed = signer.sign_to_vecbox(&MESSAGE);
        assert_eq!(signed.signature().as_array(), &expected);
    }

    let mut state = crypto_sign_init();
    crypto_sign_update(&mut state, &MESSAGE);
    crypto_sign_final_create(state, &mut expected, &secret_key).expect("sign");
    let mut prehashed = Ed25519phSigner::new();
    prehashed.update(&MESSAGE);
    #[expect(deprecated)]
    let signature: Signature = prehashed.finalize(&signer.secret_key);
    assert_eq!(signature.as_array(), &expected);
}

#[cfg(feature = "alloc")]
#[test]
fn creating_boxes_is_deprecated() {
    use dryoc::classic::crypto_box::{crypto_box_open_easy, crypto_box_seal_open};
    use dryoc::dryocbox::{DryocBox, VecBox};

    let (alice_pk, alice_sk) = x25519(1);
    let (bob_pk, bob_sk) = x25519(2);
    let nonce = [4u8; 24];
    let shared = PrecalcSecretKey::precalculate(&bob_pk, &alice_sk).expect("shared key");

    #[expect(deprecated)]
    let encrypted: VecBox =
        DryocBox::encrypt(&MESSAGE, &nonce, &bob_pk, &alice_sk).expect("encrypt");
    #[expect(deprecated)]
    let to_vecbox =
        DryocBox::encrypt_to_vecbox(&MESSAGE, &nonce, &bob_pk, &alice_sk).expect("encrypt");
    #[expect(deprecated)]
    let precalculated: VecBox =
        DryocBox::precalc_encrypt(&MESSAGE, &nonce, &shared).expect("encrypt");
    #[expect(deprecated)]
    let precalculated_to_vecbox =
        DryocBox::precalc_encrypt_to_vecbox(&MESSAGE, &nonce, &shared).expect("encrypt");
    for boxed in [encrypted, to_vecbox, precalculated, precalculated_to_vecbox] {
        let mut opened = [0u8; MESSAGE.len()];
        crypto_box_open_easy(&mut opened, &boxed.to_vec(), &nonce, &alice_pk, &bob_sk)
            .expect("decrypt");
        assert_eq!(opened, MESSAGE);
    }

    #[expect(deprecated)]
    let sealed: VecBox = DryocBox::seal(&MESSAGE, &bob_pk).expect("seal");
    #[expect(deprecated)]
    let sealed_to_vecbox = DryocBox::seal_to_vecbox(&MESSAGE, &bob_pk).expect("seal");
    for sealed in [sealed, sealed_to_vecbox] {
        let mut opened = [0u8; MESSAGE.len()];
        crypto_box_seal_open(&mut opened, &sealed.to_vec(), &bob_pk, &bob_sk).expect("open");
        assert_eq!(opened, MESSAGE);
    }
}
