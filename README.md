[![Docs](https://docs.rs/dryoc/badge.svg)](https://docs.rs/dryoc) [![Crates.io](https://img.shields.io/crates/v/dryoc)](https://crates.io/crates/dryoc) [![Build & test](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/brndnmtthws/dryoc/actions/workflows/build-and-test.yml) [![Codecov](https://img.shields.io/codecov/c/github/brndnmtthws/dryoc)](https://app.codecov.io/gh/brndnmtthws/dryoc/)

[💬 Join the Matrix chat](https://matrix.to/#/#dryoc:frens.io)

# dryoc: Don't Roll Your Own Crypto™<sup>[^1]</sup>

**dryoc** is a pure-Rust cryptography library with post-quantum encryption and signatures, protected memory, and `#![no_std]` support. It outperforms libsodium on common workloads (up to **4x**, see [benchmarks](BENCHMARKS.md)).

![Granny says no](dryoc.png)

## Why dryoc?

* **Fast:** Pure Rust kernels with runtime CPU feature detection (AVX-512, AVX2, NEON, SVE2) that outperform libsodium's C implementations on common workloads.
* **Post-quantum ready:** ML-KEM-768 key encapsulation, X-Wing hybrid (ML-KEM + X25519), RFC 9180 HPKE sealed boxes, ML-DSA-65 and ML-DSA-87 signatures (FIPS 204), and allocation-free SLH-DSA-SHAKE-128s signatures (FIPS 205).
* **Type-safe API:** Fixed-size Rust types for keys, nonces, and ciphertexts that catch length and type errors at compile time.
* **Libsodium compatible:** `crypto_*` API matching libsodium wire formats and functions for integration or migration (see [compatibility notes](COMPATIBILITY.md)).
* **Hardened and flexible:** Protected memory on Unix and Windows, memory zeroization, `#![no_std]` / `alloc` support, and Serde implementations.
* **Python and Wasm support:** Python 3.11+ bindings (`pip install dryoc`, including free-threaded CPython support) and WebAssembly (`wasm32-unknown-unknown`) with optional SIMD.

---

## Quick Start

Add `dryoc` to your `Cargo.toml`:

```toml
[dependencies]
dryoc = "2"
```

Upgrading from dryoc 1.x? See [UPGRADING.md](UPGRADING.md).

### Type-Safe Rustaceous API (Recommended)

```rust
use dryoc::dryocsecretbox::*;
use dryoc::types::*;

// Generate a random key and nonce using type-safe fixed-size arrays
let key = Key::generate();
let nonce = Nonce::generate();
let message = b"Hello, post-quantum world!";

// Encrypt and authenticate in one step
let box_ = DryocSecretBox::encrypt_to_vecbox(message, &nonce, &key).expect("encryption failed");
let decrypted = box_.decrypt_to_vec(&nonce, &key).expect("authentication failed");
assert_eq!(message, &decrypted[..]);
```

---

## Performance

Measured in single-threaded benchmark runs (`-Ctarget-cpu=native`, same process and buffers) comparing `dryoc` against libsodium 1.0.22:

| Workload | Intel Xeon 6975P-C (AVX-512) | Arm Neoverse V3 (NEON/SVE2) |
| --- | ---: | ---: |
| **Poly1305 (1 MiB)** | **4.29x faster** | **3.61x faster** |
| **XSalsa20-Poly1305 (1 MiB)** | **2.71x faster** | **4.00x faster** |
| **XSalsa20-Poly1305 (1 KiB)** | **3.27x faster** | **2.60x faster** |
| **BLAKE2b (694 kB)** | **1.17x faster** | **1.42x faster** |

![dryoc speedup over libsodium by workload](benchmarks/speedup.svg)

*No special compiler flags required:* CPU extensions (AVX-512, AVX2, NEON, SVE2, SHA-2/SHA-3) are detected at runtime with `std`. Post-quantum operations (ML-KEM-768, X-Wing) achieve **1.5x–3.8x** performance gains over reference C code. Detailed benchmarks and methodology are available in [BENCHMARKS.md](BENCHMARKS.md).

---

## Post-Quantum & Modern Features

`dryoc` goes beyond classic NaCl/libsodium algorithms with these additional primitives:

* **ML-KEM-768 and X-Wing hybrid:** NIST FIPS 203 post-quantum key encapsulation mechanism and the X-Wing post-quantum hybrid scheme (ML-KEM-768 + X25519).
* **ML-DSA-65 and ML-DSA-87:** Pure ML-DSA detached signatures (FIPS 204) with an optional context, available in the Rust API under `dryoc::sign`.
* **HPKE sealed boxes:** RFC 9180 Hybrid Public Key Encryption using X-Wing, HKDF-SHA256, and ChaCha20-Poly1305.
* **SLH-DSA-SHAKE-128s:** Stateless hash-based signatures (NIST FIPS 205). Signing and verification need no heap allocation.
* **SHA-3 and XOF:** SHA3-256/512 and SHAKE/TurboSHAKE extendable-output functions based on Keccak.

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

## Security & Unsafe Code

`dryoc` has not undergone a third-party security audit.

`dryoc` minimizes `unsafe` code: most of it is in OS protected-memory calls, zeroization, and vectorized SIMD/assembly kernels, plus a few small helpers. Every use is documented in the [unsafe code inventory](https://docs.rs/dryoc/latest/dryoc/unsafe_code/index.html).

---

## License & Acknowledgements

Licensed under the MIT License. Inspired by and compatible with [libsodium](https://doc.libsodium.org/) and [NaCl](https://nacl.cr.yp.to/).

[^1]: Not actually trademarked.
