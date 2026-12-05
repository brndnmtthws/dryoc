[![Docs](https://docs.rs/dryoc/badge.svg)](https://docs.rs/dryoc) [![Crates.io](https://img.shields.io/crates/v/dryoc)](https://crates.io/crates/dryoc) [![Build & test](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml) [![Codecov](https://img.shields.io/codecov/c/github/brndnmtthws/dryoc)](https://app.codecov.io/gh/brndnmtthws/dryoc/)

# dryoc: Don't Roll Your Own Crypto™<sup>[^1]</sup>

**dryoc** is a fast, type-safe, pure-Rust cryptography library with Python bindings and post-quantum options. The docs offer concise recommendations for common use cases and explain the tradeoffs.

![Granny says no](dryoc.png)

## Which API should I use?

**We already share a secret key.** Use [`DryocAeadEnvelope`](https://docs.rs/dryoc/latest/dryoc/dryocaead/) to encrypt a message. Anyone with the same key can open it or send a message of their own. If the recipient expects libsodium’s `secretbox` format, use [`DryocSecretBox`](https://docs.rs/dryoc/latest/dryoc/dryocsecretbox/) instead.

**I want to send someone a private message using their public key.** Use [`DryocSealedBox`](https://docs.rs/dryoc/latest/dryoc/dryocsealedbox/) with a trusted copy of the recipient’s [X-Wing public key](https://docs.rs/dryoc/latest/dryoc/kem/xwing/type.PublicKey.html). Only the matching secret key can open the message. Anyone with the public key can send one, so the box doesn’t tell the recipient who sent it. This is dryoc’s *post-quantum* option: it’s designed to resist attacks by future quantum computers. If the recipient expects a libsodium sealed box, use [`DryocBox::seal`](https://docs.rs/dryoc/latest/dryoc/dryocbox/struct.DryocBox.html#method.seal) instead. That format doesn’t offer post-quantum protection.

**I want people to be able to verify a file I publish.** Sign it. Someone with a trusted copy of your public key can check that the file was signed with your key and hasn’t changed since. Use [Ed25519](https://docs.rs/dryoc/latest/dryoc/sign/struct.SigningKeyPair.html) for libsodium compatibility. If your protocol calls for post-quantum signatures, use the format it specifies; see the options for [Rust](https://docs.rs/dryoc/latest/dryoc/sign/) and [Python](python/README.md#post-quantum-signatures).

**I want post-quantum protection for HTTPS.** Follow your TLS provider’s upgrade guidance rather than building your own way for clients and servers to exchange keys. For other established protocols, follow their own upgrade guidance.

See the [post-quantum migration guide](POST_QUANTUM.md), [API documentation](https://docs.rs/dryoc), and [libsodium compatibility notes](COMPATIBILITY.md).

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

Pure-Rust kernels with runtime CPU feature detection (AVX-512, AVX2, NEON, SVE2, SHA-2/SHA-3) outperform libsodium 1.0.22 by up to **4x** on common workloads in single-threaded benchmark runs (`-Ctarget-cpu=native`, same process and buffers):

| Workload | Intel Xeon 6975P-C (AVX-512) | Arm Neoverse V3 (NEON/SVE2) |
| --- | ---: | ---: |
| **Poly1305 (1 MiB)** | **4.29x faster** | **3.61x faster** |
| **XSalsa20-Poly1305 (1 MiB)** | **2.71x faster** | **4.00x faster** |
| **XSalsa20-Poly1305 (1 KiB)** | **3.27x faster** | **2.60x faster** |
| **BLAKE2b (694 kB)** | **1.17x faster** | **1.42x faster** |

![dryoc speedup over libsodium by workload](benchmarks/speedup.svg)

*No special compiler flags required:* CPU extensions are detected at runtime with `std` (or selected from compile-time target features without `std`). Post-quantum KEM operations (ML-KEM-768, X-Wing) achieve **1.5x–3.8x** speedups over reference C code. Detailed methodology and numbers are in [BENCHMARKS.md](BENCHMARKS.md).

---

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `std` | **Yes** | Enables `alloc`, runtime CPU feature detection, and `Error::Io`. |
| `alloc` | *With `std`* | Heap-allocating APIs (`Vec<u8>` conversions, `VecBox` types, `pwhash`). |
| `protected` | **Yes** | Guarded, page-aligned protected memory on Unix and Windows (implies `std`). |
| `serde` | **Yes** | `Serialize` / `Deserialize` implementations for keys, nonces, and ciphertexts. |
| `base64` | **Yes** | Password hashing string helpers (implies `alloc`). |
| `wincode_0_6` | No | Direct binary serialization via `wincode 0.6` for box types (implies `alloc`). |
| `simd_backend` | No | Opt-in portable SIMD implementations (effective only with `nightly`). |
| `nightly` | No | Nightly toolchain support for `portable_simd` and `Allocator` impls. |

### `#![no_std]` Support

`dryoc` is `#![no_std]` compatible out of the box. Fixed-size arrays and stack-allocated types work without heap allocation or `std`:

```toml
dryoc = { version = "2", default-features = false }
```

Enable `features = ["alloc"]` on embedded/custom targets with a heap allocator.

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
