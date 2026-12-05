[![Docs](https://docs.rs/dryoc/badge.svg)](https://docs.rs/dryoc) [![Crates.io](https://img.shields.io/crates/v/dryoc)](https://crates.io/crates/dryoc) [![Build & test](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml) [![Codecov](https://img.shields.io/codecov/c/github/brndnmtthws/dryoc)](https://app.codecov.io/gh/brndnmtthws/dryoc/)

# dryoc: Don't Roll Your Own Crypto™<sup>[^1]</sup>

**dryoc** is a fast, type-safe, pure-Rust cryptography library with Python bindings and post-quantum options. The docs offer concise recommendations for common use cases and explain the tradeoffs.

![Granny says no](dryoc.png)

## Choose an API

| If you need to… | Start here |
| --- | --- |
| Encrypt with a shared key | Use [`DryocAeadEnvelope`](src/dryocaead.rs) for XChaCha20-Poly1305 with a generated nonce. Use [`DryocSecretBox`](src/dryocsecretbox.rs) when you need the libsodium secret-box format. |
| Encrypt to a recipient's public key | Use [`DryocSealedBox`](src/dryocsealedbox.rs) when both ends can use dryoc's X-Wing HPKE profile. It does not authenticate the sender and is not compatible with libsodium sealed boxes. |
| Add post-quantum signatures | Use the [ML-DSA parameter set](src/sign.rs) your protocol requires. If you need a hash-based alternative, consider [SLH-DSA-SHAKE-128s](src/slh_dsa/mod.rs): larger signatures, slower signing. Both are [available in Python](python/README.md#post-quantum-signatures). |
| Upgrade TLS or another established protocol | Follow that protocol's migration path. Don't build a handshake out of dryoc primitives. |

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

let key = Key::generate();
let message = b"Hello, world!";

// The envelope generates and stores a fresh nonce.
let envelope =
    DryocAeadEnvelope::seal_to_vecbox(message, None, &key).expect("seal failed");
let decrypted = envelope.open_to_vec(None, &key).expect("open failed");
assert_eq!(message, decrypted.as_slice());
```

Pass `Some(aad)` instead of `None` to authenticate unencrypted metadata alongside the ciphertext.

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

`dryoc` has **not** undergone a third-party security audit. Implementing standard algorithms (such as FIPS 203, FIPS 204, or FIPS 205) does not provide FIPS module validation or CNSA product compliance.

`dryoc` minimizes `unsafe` code: most of it is in OS protected-memory calls, zeroization, and vectorized SIMD/assembly kernels, plus a few small helpers. Every non-test use is documented in the [unsafe code inventory](https://docs.rs/dryoc/latest/dryoc/unsafe_code/index.html).

---

## License & Acknowledgements

Licensed under the MIT License. Inspired by [libsodium](https://doc.libsodium.org/) and [NaCl](https://nacl.cr.yp.to/).

[^1]: Not actually trademarked.
