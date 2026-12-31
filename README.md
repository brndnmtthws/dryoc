[![Docs](https://docs.rs/dryoc/badge.svg)](https://docs.rs/dryoc) [![Crates.io](https://img.shields.io/crates/v/dryoc)](https://crates.io/crates/dryoc) [![Build & test](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml) [![Codecov](https://img.shields.io/codecov/c/github/brndnmtthws/dryoc)](https://app.codecov.io/gh/brndnmtthws/dryoc/)

# dryoc: Don't Roll Your Own Crypto™<sup>[^1]</sup>

**dryoc** is a type-safe, pure-Rust cryptography library with Python bindings and post-quantum options.

* **SIMD acceleration.** On supported Arm64 and x86-64 CPUs, dryoc uses SIMD to speed up cryptographic operations, including Ed25519 table lookups designed to run in constant time.
* **Constant-time code.** To mitigate timing side channels, dryoc uses constant-time operations to compare authentication tags and select the shared secret during ML-KEM decapsulation.

See [how dryoc compares with libsodium](#performance).

![Granny says no](dryoc.png)

## Which API should I use?

**Encrypt with a shared key.** Use [`DryocAeadEnvelope`](https://docs.rs/dryoc/latest/dryoc/dryocaead/) to encrypt a message. Anyone with the same key can open it or send a message of their own. If the recipient expects libsodium’s `secretbox` format, use [`DryocSecretBox`](https://docs.rs/dryoc/latest/dryoc/dryocsecretbox/) instead.

**Encrypt with the recipient’s public key.** Use [`DryocSealedBox`](https://docs.rs/dryoc/latest/dryoc/dryocsealedbox/) if the recipient’s software supports dryoc’s sealed-box format. Get a trusted copy of their [X-Wing public key](https://docs.rs/dryoc/latest/dryoc/kem/xwing/type.PublicKey.html). Only the matching secret key can open the message. Anyone with the public key can send one, so the box doesn’t tell the recipient who sent it. This format is designed to resist attacks by future quantum computers. If the recipient expects a libsodium sealed box, use [`DryocBox::seal`](https://docs.rs/dryoc/latest/dryoc/dryocbox/struct.DryocBox.html#method.seal) instead. That format doesn’t offer post-quantum protection.

**Sign a file.** Anyone with a trusted copy of your public key can check that the file was signed with your key and hasn’t changed since. For new applications, choose ML-DSA-65 ([Rust](https://docs.rs/dryoc/latest/dryoc/sign/mldsa65/), [Python](python/README.md#post-quantum-signatures)) when your protocol allows it. Use [Ed25519](https://docs.rs/dryoc/latest/dryoc/sign/struct.SigningKeyPair.html) for libsodium compatibility. If you already sign with Ed25519, see the [NIST transition dates](POST_QUANTUM.md#nist-transition-dates) and [release-signing example](POST_QUANTUM.md#rotating-a-release-signing-root).

**Upgrade HTTPS.** For post-quantum protection, follow your TLS provider’s upgrade guidance rather than building your own way for clients and servers to exchange keys. For other established protocols, follow their own upgrade guidance.

See the [public-key API and sender authentication inventory](PUBLIC_KEY_APIS.md), [post-quantum migration guide](POST_QUANTUM.md), [API documentation](https://docs.rs/dryoc), and [libsodium compatibility notes](COMPATIBILITY.md).

---

## Quick Start

Add `dryoc` to your `Cargo.toml` (Rust 1.89+):

```toml
[dependencies]
dryoc = "2"
```

Upgrading from dryoc 1.x? See [UPGRADING.md](UPGRADING.md). For Python (`pip install dryoc` or `uv add dryoc`), see [python/README.md](python/README.md).

### Shared-Key Encryption (`DryocAeadEnvelope`)

```rust
use dryoc::dryocaead::{DryocAeadEnvelope, Key};
use dryoc::types::NewByteArray;

fn main() -> Result<(), dryoc::Error> {
    let key = Key::generate(); // Use a random key, not a password.
    let message = b"Hello, world!";

    let envelope = DryocAeadEnvelope::seal_to_vecbox(message, None, &key)?;
    let decrypted = envelope.open_to_vec(None, &key)?;
    assert_eq!(message, decrypted.as_slice());
    Ok(())
}
```

Pass `None` if you only need to protect the message. To tie the message to a record, pass `Some(record_id)` instead. You must supply the same ID to open the envelope. The envelope does not store or encrypt the ID.

---

## Performance

The table compares dryoc with libsodium 1.0.22 on the same buffers and a single core. Every row measures dryoc compiled with `-Ctarget-cpu=native`. Results depend on the processor, operation, and message size.

| Workload | Intel Xeon 6975P-C (AVX-512) | Arm Neoverse V3 (NEON/SVE2) |
| --- | ---: | ---: |
| **Poly1305 (1 MiB)** | **4.29x faster** | **3.64x faster** |
| **XSalsa20-Poly1305 (1 MiB)** | **2.71x faster** | **3.99x faster** |
| **XSalsa20-Poly1305 (1 KiB)** | **3.27x faster** | **2.66x faster** |
| **BLAKE2b (694 kB)** | **1.17x faster** | **1.42x faster** |
| **X25519 public-key derivation** | **2.29x faster** | **1.74x faster** |
| **X25519 shared-secret computation** | **1.54x faster** | **1.84x faster** |
| **Secretstream push (64 B)** | **1.97x faster** | **2.09x faster** |
| **Secretstream push (16 KiB)** | **1.69x faster** | **6.03x faster** |

See the X25519 and secretstream timings on [Intel](BENCHMARKS.md#x25519-and-secretstream-on-intel) and [Arm](BENCHMARKS.md#x25519-and-secretstream-on-arm), including builds without `target-cpu=native`.

![dryoc speedup over libsodium by workload](benchmarks/speedup.svg)

With `std`, CPU extensions are detected at runtime and no special compiler flags are required; [without `std`](#no_std-support), they are selected from compile-time target features. In the native builds on these two CPUs, ML-KEM-768 and X-Wing operations measured **1.5×–3.4×** as fast as libsodium. See [BENCHMARKS.md](BENCHMARKS.md#key-encapsulation-ml-kem-768-and-x-wing) for the per-operation timings.

---

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `std` | **Yes** | Enables `alloc`, runtime CPU feature detection, and `Error::Io`. |
| `alloc` | *With `std`* | Heap-allocating APIs (`Vec<u8>` conversions, `VecBox` types, `pwhash`). |
| `protected` | **Yes** | Guarded, page-aligned protected memory on Unix and Windows (implies `std`). On Rust 1.100+, `PageAlignedAllocator` implements `std::alloc::Allocator`. |
| `serde` | **Yes** | `Serialize` / `Deserialize` implementations for keys, nonces, and ciphertexts. |
| `base64` | **Yes** | Password hashing string helpers (implies `alloc`). |
| `wincode_0_6` | No | Direct binary serialization via `wincode 0.6` for box types (implies `alloc`). |
| `simd_backend` | No | Portable SIMD on nightly; replaces the native BLAKE2b implementation. Not needed for native SIMD. |
| `nightly` | No | Nightly toolchain support for portable SIMD and documentation feature annotations. |

### `#![no_std]` Support

`dryoc` is `#![no_std]` compatible out of the box. Fixed-size arrays and stack-allocated types work without heap allocation or `std`:

```toml
dryoc = { version = "2", default-features = false }
```

Enable `features = ["alloc"]` on embedded/custom targets with a heap allocator.

Without `std`, `dryoc` selects its hardware kernels at compile time, so enable the extensions your CPUs support. On 64-bit Arm Linux, for example, `RUSTFLAGS=-Ctarget-feature=+sha2,+sha3` turns on hardware SHA-2 and the faster ML-KEM and X-Wing hashing. On x86-64, `+avx2,+bmi1,+bmi2,+sha` covers most of the kernels, including hardware SHA-256.

---

## Platform Support & WebAssembly

* **x86_64 & AArch64:** SIMD and assembly kernels with automatic runtime CPU dispatch.
* **WebAssembly (`wasm32-unknown-unknown`):** Supported out of the box. Compile with `RUSTFLAGS=-Ctarget-feature=+simd128` to enable WebAssembly SIMD kernels.
* **Python bindings:** Available on PyPI via `pip install dryoc` (see [python/README.md](python/README.md)).

---

## Security, Compliance & Unsafe Code

dryoc has **not** had an independent security audit. Using standard algorithms does not, by itself, make a product FIPS validated or CNSA compliant.

`dryoc` minimizes `unsafe` code: most of it is in OS protected-memory calls, zeroization, and vectorized SIMD/assembly kernels, plus a few small helpers. Every non-test use is documented in the [unsafe code inventory](https://docs.rs/dryoc/latest/dryoc/unsafe_code/index.html).

---

## License & Acknowledgements

Licensed under the MIT License. Inspired by [libsodium](https://doc.libsodium.org/) and [NaCl](https://nacl.cr.yp.to/).

[^1]: Not actually trademarked.
