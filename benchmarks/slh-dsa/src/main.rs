use std::ffi::{CStr, c_char, c_int, c_void};
use std::hint::black_box;
use std::ptr::{self, NonNull};
use std::time::Instant;

use dryoc::slh_dsa::shake_128s::{
    KeyPair, PUBLIC_KEY_BYTES, PublicKey, SECRET_KEY_BYTES, SIGNATURE_BYTES, verify,
};
use dryoc::types::{ByteArray, MutByteArray, StackByteArray};

type Signature = [u8; SIGNATURE_BYTES];
type RawSecret = [u8; SECRET_KEY_BYTES];
type RawPublic = [u8; PUBLIC_KEY_BYTES];

// SAFETY: The build script compiles openssl.c, which defines these C ABI
// functions with matching pointer, buffer, and length types.
unsafe extern "C" {
    fn bench_openssl_version() -> *const c_char;
    fn bench_signature_new() -> *mut c_void;
    fn bench_signature_free(algorithm: *mut c_void);
    fn bench_keygen() -> *mut c_void;
    fn bench_import(public: *const RawPublic, secret: *const RawSecret) -> *mut c_void;
    fn bench_export_secret(key: *const c_void, output: *mut RawSecret);
    fn bench_key_free(key: *mut c_void);
    fn bench_sign(
        algorithm: *mut c_void,
        key: *mut c_void,
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: usize,
        signature: *mut Signature,
    );
    fn bench_verify(
        algorithm: *mut c_void,
        key: *mut c_void,
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: usize,
        signature: *const Signature,
    ) -> c_int;
}

struct OpenSsl(NonNull<c_void>);
struct OpenSslKey(NonNull<c_void>);

impl OpenSsl {
    fn new() -> Self {
        // SAFETY: This takes no arguments and returns a newly owned
        // EVP_SIGNATURE.
        Self(NonNull::new(unsafe { bench_signature_new() }).unwrap())
    }

    fn sign(&self, key: &OpenSslKey, message: &[u8], context: &[u8], signature: &mut Signature) {
        // SAFETY: Handles live through the call, and slice lengths and the
        // fixed-size output match the buffers. The C shim retains no pointers.
        unsafe {
            bench_sign(
                self.0.as_ptr(),
                key.0.as_ptr(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                signature,
            );
        }
    }

    fn verify(
        &self,
        key: &OpenSslKey,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> bool {
        // SAFETY: Handles live through the call, and slice lengths and the
        // fixed-size signature match the buffers. The C shim retains no
        // pointers.
        unsafe {
            bench_verify(
                self.0.as_ptr(),
                key.0.as_ptr(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                signature,
            ) == 1
        }
    }
}

impl Drop for OpenSsl {
    fn drop(&mut self) {
        // SAFETY: This handle is owned by self and freed exactly once.
        unsafe { bench_signature_free(self.0.as_ptr()) }
    }
}

impl OpenSslKey {
    fn generate() -> Self {
        // SAFETY: This takes no arguments and returns a newly owned EVP_PKEY.
        Self(NonNull::new(unsafe { bench_keygen() }).unwrap())
    }

    fn import(public: &PublicKey, secret: Option<&RawSecret>) -> Self {
        let secret = secret.map_or(ptr::null(), std::ptr::from_ref);
        // SAFETY: The borrowed arrays have the sizes expected by the shim.
        // Null imports only the public key. OpenSSL copies the supplied bytes.
        Self(NonNull::new(unsafe { bench_import(public.as_array(), secret) }).unwrap())
    }

    fn export_secret(&self) -> StackByteArray<SECRET_KEY_BYTES> {
        let mut secret = StackByteArray::default();
        // SAFETY: self owns a live key and the output has exactly
        // SECRET_KEY_BYTES bytes.
        unsafe { bench_export_secret(self.0.as_ptr(), secret.as_mut_array()) }
        secret
    }
}

impl Drop for OpenSslKey {
    fn drop(&mut self) {
        // SAFETY: This handle is owned by self and freed exactly once.
        unsafe { bench_key_free(self.0.as_ptr()) }
    }
}

fn interop(openssl: &OpenSsl, dryoc_key: &KeyPair) {
    let openssl_generated = OpenSslKey::generate();
    let dryoc_public = dryoc_key.public_key();
    let openssl_verifier = OpenSslKey::import(&dryoc_public, None);
    let openssl_public = KeyPair::from_secret_key_bytes(&openssl_generated.export_secret()[..])
        .unwrap()
        .public_key();
    let message = b"dryoc and OpenSSL interop";
    let mut signature = [0; SIGNATURE_BYTES];
    for context in [&[][..], &[0, 0xff, 0x74]] {
        dryoc_key
            .sign_into(&mut signature, message, context)
            .unwrap();
        assert!(openssl.verify(&openssl_verifier, message, context, &signature));
        assert!(!openssl.verify(&openssl_verifier, message, b"other", &signature));
        openssl.sign(&openssl_generated, message, context, &mut signature);
        verify(&openssl_public, message, context, &signature).unwrap();
        assert!(verify(&openssl_public, message, b"other", &signature).is_err());
    }
}

fn measure<T>(batch: usize, operation: &mut impl FnMut() -> T) -> f64 {
    // Drop generated keys after timing and reserve result storage up front.
    let mut outputs = Vec::with_capacity(batch);
    let start = Instant::now();
    for _ in 0..batch {
        outputs.push(black_box(operation()));
    }
    black_box(start.elapsed().as_secs_f64() * 1e6 / batch as f64)
}

fn compare<A, B>(
    label: &str,
    batch: usize,
    mut dryoc: impl FnMut() -> A,
    mut openssl: impl FnMut() -> B,
) {
    const SAMPLES: usize = 7;
    measure(batch, &mut dryoc);
    measure(batch, &mut openssl);
    let mut dryoc_samples = [0.0; SAMPLES];
    let mut openssl_samples = [0.0; SAMPLES];
    for (i, (a, b)) in dryoc_samples
        .iter_mut()
        .zip(&mut openssl_samples)
        .enumerate()
    {
        if i % 2 == 0 {
            *a = measure(batch, &mut dryoc);
            *b = measure(batch, &mut openssl);
        } else {
            *b = measure(batch, &mut openssl);
            *a = measure(batch, &mut dryoc);
        }
    }
    dryoc_samples.sort_by(f64::total_cmp);
    openssl_samples.sort_by(f64::total_cmp);
    let a = dryoc_samples[SAMPLES / 2];
    let b = openssl_samples[SAMPLES / 2];
    println!(
        "{label:18} {a:9.2} [{:8.2}, {:8.2}] {b:9.2} [{:8.2}, {:8.2}] {:6.2}x",
        dryoc_samples[0],
        dryoc_samples[SAMPLES - 1],
        openssl_samples[0],
        openssl_samples[SAMPLES - 1],
        b / a
    );
}

fn main() {
    let openssl = OpenSsl::new();
    let dryoc_key = KeyPair::generate().unwrap();
    interop(&openssl, &dryoc_key);
    // SAFETY: OpenSSL returns a static NUL-terminated version string.
    let version = unsafe { CStr::from_ptr(bench_openssl_version()) };
    println!(
        "{} default provider; bidirectional interoperability passed",
        version.to_string_lossy()
    );
    if std::env::args().nth(1).as_deref() == Some("--interop-only") {
        return;
    }

    let dryoc_public = dryoc_key.public_key();
    let openssl_key = OpenSslKey::import(&dryoc_public, Some(dryoc_key.as_secret_key_bytes()));
    let openssl_public = OpenSslKey::import(&dryoc_public, None);
    println!("Times in us/op, median [min, max] of seven batch averages");
    println!(
        "                   dryoc                        OpenSSL                      \
         OpenSSL/dryoc"
    );
    compare(
        "keygen",
        4,
        || KeyPair::generate().unwrap(),
        OpenSslKey::generate,
    );

    let message = (0..1_048_576).map(|i| i as u8).collect::<Vec<_>>();
    let mut dryoc_signature = [0; SIGNATURE_BYTES];
    let mut openssl_signature = [0; SIGNATURE_BYTES];
    for message in [&message[..32], &message[..1024], &message[..]] {
        compare(
            &format!("sign {} B", message.len()),
            2,
            || {
                dryoc_key
                    .sign_into(&mut dryoc_signature, black_box(message), &[])
                    .unwrap();
                black_box(&dryoc_signature);
            },
            || {
                openssl.sign(
                    &openssl_key,
                    black_box(message),
                    &[],
                    &mut openssl_signature,
                )
            },
        );
        compare(
            &format!("verify {} B", message.len()),
            64,
            || {
                verify(
                    &dryoc_public,
                    black_box(message),
                    &[],
                    black_box(&dryoc_signature),
                )
                .unwrap()
            },
            || {
                assert!(openssl.verify(
                    &openssl_public,
                    black_box(message),
                    &[],
                    black_box(&dryoc_signature)
                ))
            },
        );
    }
}
