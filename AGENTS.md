# Repository Guidelines

## Project Overview

`dryoc` is a pure-Rust cryptography crate intended to be mostly compatible with
libsodium while also offering a more idiomatic Rust API. The public API has two
main surfaces:

- `src/classic/`: libsodium-like functions and type aliases.
- Top-level modules such as `dryocbox`, `dryocsecretbox`, `dryocstream`, `kdf`,
  `kx`, `pwhash`, and `sign`: the Rustaceous API.

Keep changes conservative. This is security-sensitive code, so compatibility,
constant-time behavior, memory zeroing, and feature-gated API shape matter more
than convenience refactors.

## Toolchain And Features

- The crate uses Rust 2024. `Cargo.toml` declares `rust-version = "1.89"`;
  avoid newer language features unless the MSRV is intentionally changed.
- Rust 2024 reserves `gen` as a keyword. Random generation APIs are named
  `generate` (for example, `Key::generate()`); the legacy `gen`/`r#gen`
  aliases were removed.
- The crate is `#![no_std]`. Default features are `base64`, `protected`,
  `serde`, and `std`: defaults cover what most users want, and opt-in
  features are limited to pre-1.0 dependencies (`wincode_*`), nightly-only
  code, and `no_std` builds.
- Core features:
  - `std`: implies `alloc`; runtime CPU feature detection and `Error::Io`.
    Without it, `has_x86_feature!`/`has_aarch64_feature!` (in `src/lib.rs`)
    fall back to compile-time `cfg!(target_feature = ...)`; only the feature
    tokens' constructors call them, never `std::arch::is_*_feature_detected!`
    directly.
  - `alloc`: every API that allocates (`Vec<u8>` byte-trait impls, `Vec*`
    aliases, `*_to_vec`/`*_to_vecbox`, `randombytes_buf`, password hashing).
    Gate such items with `#[cfg(feature = "alloc")]` and import
    `alloc::vec::Vec`/`alloc::string::String` explicitly; APIs over arrays and
    caller-provided slices must build with no features.
  - Unit tests may use `std`; import the `Vec`/`String` prelude items with
    `use crate::test_prelude::*;` and gate tests that call `alloc` APIs.
- Optional features:
  - `serde`: serialization support for supported types; enabled by default.
  - `base64`: password-hash string helpers; implies `alloc`, enabled by
    default, and does not add a dependency.
  - `wincode_0_6`: direct binary serialization support for Rustaceous box
    types with wincode 0.6; implies `alloc`. wincode is pre-1.0 and public
    API, so each supported wincode version gets its own
    `wincode_<major>_<minor>` feature; add new versions alongside, never rename
    or repoint an existing one.
  - `protected`: protected memory APIs on Unix/Windows; implies `std`, enabled
    by default. Enables `winapi` on Windows; Unix uses the `libc` dependency
    enabled by `alloc`. On Rust 1.100+, `PageAlignedAllocator` automatically
    implements `std::alloc::Allocator`.
  - `nightly`: extra doc cfg support and portable SIMD for `simd_backend`. It
    does not imply `protected` or `std`, so `simd_backend,nightly` works in `no_std`.
  - `simd_backend`: SIMD-backed internals; in CI this is used with `nightly`.
- Do not commit a `Cargo.lock` for routine library changes unless the project
  policy changes. The one exception is `python/Cargo.lock`, which is committed
  because it pins the dependencies of the shipped binary wheels
  (`python/.gitignore` un-ignores it).

## Common Commands

Use focused commands while developing, then broaden coverage before handing off:

```sh
cargo check
cargo check --no-default-features
cargo check --no-default-features --features alloc
RUSTFLAGS='--cfg getrandom_backend="custom"' \
  cargo build --target thumbv7em-none-eabihf --no-default-features --features alloc
cargo test
cargo test --no-default-features
cargo test --no-default-features --features std
cargo test --no-default-features --features std,serde
cargo test --features base64
cargo test --features wincode_0_6
cargo +nightly test --features nightly
cargo +nightly test --features simd_backend,nightly
cargo clippy --features default -- -D warnings
cargo +nightly fmt --all -- --check
```

CI uses `cargo nextest` when available, with the `ci` Cargo profile
(`--cargo-profile ci`; nextest's own `--profile` picks a nextest profile): it
is `dev` at opt-level 1 with line tables, so debug assertions and overflow
checks stay on while the SIMD intrinsics, which unoptimized x86-64 builds call
out of line, are inlined. A feature set's suite contains the suite of every
subset, so CI runs the suites for the largest sets and lints every feature set
in the `features / clippy` job:

```sh
cargo nextest run --cargo-profile ci --features default
cargo nextest run --cargo-profile ci --no-default-features --features serde,base64,wincode_0_6
cargo nextest run --cargo-profile ci --no-default-features --features std,serde,base64,wincode_0_6
cargo +nightly nextest run --cargo-profile ci --all-features
cargo +nightly nextest run --cargo-profile ci --no-default-features --features simd_backend,nightly
```

The wasm tests run through `wasm-bindgen-test-runner` (from the
`wasm-bindgen-cli` version matching the `wasm-bindgen` in `cargo tree`), once
without and once with the `simd128` kernels. Use `cargo test --tests`, not
nextest: nextest starts one runner (a wasm-bindgen pass plus Node) per test.
`--tests` skips doctests, which are not run on wasm. CI uses the `ci-wasm`
profile, `ci` without debuginfo:

```sh
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --profile ci-wasm --target wasm32-unknown-unknown --tests --no-default-features --features std,serde,base64,wincode_0_6
RUSTFLAGS=-Ctarget-feature=+simd128 cargo test --profile ci-wasm --target wasm32-unknown-unknown --tests --no-default-features --features std,serde,base64,wincode_0_6
```

Coverage is generated on nightly with:

```sh
cargo +nightly tarpaulin --engine llvm --profile ci --features nightly,wincode_0_6 --out Xml
```

Fuzzing lives in `fuzz/` and is isolated as its own workspace:

```sh
cargo fuzz run fuzz-hashes
```

The Python bindings live in `python/`, also an isolated workspace. Run these
from `python/` (CI runs the same checks against the built wheel):

```sh
uv sync                  # .venv with the dev group; builds the extension (release)
uv run pytest
uv run ruff check ..     # ruff.toml at the root covers every Python file
uv run ruff format --check ..
uv run ty check . ../src/keccak/keccak3_aarch64.py ../src/fe25519/ladder_aarch64.py
uv sync --script ../release.py
uv run ty check --python "$(uv python find --script ../release.py)" ../release.py
uv run pyright --verifytypes dryoc --ignoreexternal
uv python install 3.11 3.14t 3.15
# PyO3 targets the interpreter it builds against (see python/Cargo.toml).
PYO3_PYTHON="$(uv python find 3.11)" cargo clippy --locked --all-targets -- -D warnings  # abi3
PYO3_PYTHON="$(uv python find 3.15)" cargo clippy --locked --all-targets -- -D warnings  # abi3t
cargo +nightly fmt --check
uv run maturin build --release --locked --out dist -i "$(uv python find 3.11)"   # cp311-abi3
uv run maturin build --release --locked --out dist -i "$(uv python find 3.14t)"  # cp314-cp314t
uv run maturin build --release --locked --out dist -i "$(uv python find 3.15)"   # cp315-abi3.abi3t
uv run maturin sdist --out dist
```

`uv sync` and `uv run` rebuild the extension whenever a file listed in
`[tool.uv] cache-keys` in `python/pyproject.toml` changes (the Rust sources of
both crates and the manifests); add new build inputs there. `python/uv.lock`
is committed and CI installs with `uv sync --locked`, so any change to
`[dependency-groups]` or `requires-python` needs `uv lock` and the updated
lockfile in the same change.

`python/Cargo.toml`'s `version` must equal the root crate's `version`: the
wheel takes its version from it, and `publish.yml` refuses a release tag when
the two differ. Bump both together.

`python/Cargo.lock` records the root crate's version and its whole dependency
graph, and every Python build is locked (`--locked` on the command line,
`[tool.maturin] locked = true` for `uv sync`, `uv run` and sdist builds).
Any change to the root version or root dependencies therefore requires
`cargo update -p dryoc --manifest-path python/Cargo.toml` and committing the
updated `python/Cargo.lock` in the same change. `publish.yml` checks this with
`cargo metadata --locked --manifest-path python/Cargo.toml` before anything
is published.

Releases are cut with `./release.py` (a `uv run --script` whose only
dependency, `tomlkit`, edits the manifests without reformatting them).
First merge a bump PR: `./release.py --bump major|minor|patch` (add
`--dry-run` to preview) sets both `Cargo.toml` versions and the README's
`dryoc = { version = ... }` snippet, runs
`cargo update -p dryoc --manifest-path python/Cargo.toml` and `uv lock` (in
`python/`), and restores every file if a step fails; it does not commit. A
bump from a prerelease finishes it (`patch` takes `2.1.0-rc.1` to `2.1.0`);
prerelease versions themselves are set by hand. Commit the changed files,
including both lockfiles, and open the PR. Then, on an up-to-date `main`, run
`./release.py --dry-run` and `./release.py`. It checks that `git`, `cargo`,
`uv` and `gh` are installed; that `main` is clean and equal to `origin/main`;
that both manifests carry the release version, which must be SemVer, newer
than every crates.io version, and a prerelease only as `-alpha.N`, `-beta.N`
or `-rc.N` (maturin maps these to PEP 440 `aN`/`bN`/`rcN`); that both
lockfiles are fresh; that the `vX.Y.Z` tag exists neither locally nor on
`origin`; that the version is on neither crates.io nor PyPI; and that
Build & test passed on `HEAD`. It then asks before creating and pushing the
annotated tag, which starts `publish.yml`.

## Formatting And Lints

- Follow `.rustfmt.toml`; it uses unstable rustfmt options, so formatting checks
  may require nightly rustfmt.
- Keep `cargo clippy -- -D warnings` clean for any feature combination you touch.
- Prefer existing local types and aliases over new wrappers.
- Keep documentation examples compiling under the feature gates they require.

## Testing Expectations

- Add or update unit tests next to the module for implementation details.
- Add integration tests in `tests/integration_tests.rs` for public API behavior,
  feature-gated serde/base64 behavior, and Classic/Rustaceous interoperability.
- For cryptographic primitives, prefer known-answer tests and libsodium
  compatibility checks over tests that only round-trip random data.
- When changing a feature-gated area, test both the enabled and relevant disabled
  configurations.
- For protected memory changes, test the default `protected` feature on
  Unix/Windows. For allocator changes, test both stable Rust 1.100+ and the MSRV.
- Native compatibility tests run in parallel threads, and libsodium's lazy
  RNG setup and `sodium_init`'s dispatch selection are unsynchronized
  globals. Prefer the `src/native_test_util.rs` wrappers, which call
  `native_test_util::init()`; any test that calls `libsodium_sys` (or a
  libsodium symbol declared in `extern "C"`) directly must call it first.
- Python tests (`python/tests/`) use PyNaCl as a test-only libsodium oracle.
  PyNaCl must never become a runtime dependency. The interop module skips
  itself with an explicit reason when PyNaCl is unavailable.

## Crypto-Specific Rules

- Do not introduce new algorithms, modes, nonce handling, key derivation rules,
  or wire formats without explicit design review.
- Preserve libsodium-compatible constants, buffer sizes, error behavior, and
  function semantics in `src/classic/`.
- Avoid data-dependent branches or memory access patterns in code that handles
  secrets.
- Use the constant-time helpers in `src/constant_time.rs` for equality
  (`ct_eq_bytes`, `verify_ct`) and for selection masks (`ct_eq_u64`,
  `ct_mask`, and `ct_masks` for many at once). Masks pass through their
  optimization barrier, so do not build one from a secret comparison by hand.
- Ensure secret material is zeroized where existing types expect that behavior.
- Kernels (portable, SIMD, intrinsics, `asm!`) zeroize, once per call rather
  than per block, every working copy of key-, keystream-, or key-derived state
  whose address reaches memory in optimized code: storage passed by reference
  to a non-inlined function (`#[inline(never)]` loops, out-of-line helpers) or
  used as an `asm!` memory operand. Iterate secret `Copy` arrays by reference
  so no iterator-owned copy is made. Values that only flow through inlined
  helpers live in registers and spill slots, which Rust cannot reliably wipe;
  do not add wipes that force them into memory, and say so at the kernel.
- Treat nonce generation and reuse rules as part of the API contract; do not
  silently change them.
- Any new `unsafe` must be small, documented by surrounding invariants, and
  covered by tests. Prefer existing unsafe wrappers and allocation helpers.
- Detected `#[target_feature]` kernels are named `*_unchecked` and entered
  only through a safe `#[inline(always)]` wrapper beside them that takes the
  matching feature token (`src/x86.rs`, `src/x86_64.rs`, `src/aarch64.rs`) by
  value; that wrapper holds the kernel's one `unsafe` call. Tokens are only
  constructed by their detection functions (`new`, and the `avx512vl`
  refinements), which use `has_x86_feature!`/`has_aarch64_feature!`; dispatch
  enums hold them. Do not call those macros outside the token constructors.
  The WebAssembly `simd128` kernels are not detected: they are compiled only
  when the crate itself has the target feature, so they are ordinary safe
  functions without `#[target_feature]`, `*_unchecked` names or tokens.
- Put a `// SAFETY:` comment immediately before every non-test `unsafe` block,
  `unsafe impl`, `unsafe extern`, or `unsafe fn`; explain the concrete pointer,
  aliasing, initialization, layout, or OS-call invariant that makes it valid.
- When adding, removing, or materially changing non-test `unsafe`, update the
  unsafe code inventory in `src/unsafe_code.rs` (the README footnote only
  links to it).
- Test-only `unsafe` should stay confined to compatibility checks or platform
  probes, and it does not need to be listed in the unsafe inventory.

## Module Map

- `build.rs`: sets the `dryoc_*` cfgs: `dryoc_native_tests` (tests against
  libsodium; not under Miri or on wasm), `dryoc_stream_kernel` (the target has
  an intrinsics kernel for ChaCha20 and Salsa20), `dryoc_salsa20_kernel`
  (Salsa20 has a vector kernel: that one, or portable SIMD with
  `simd_backend,nightly`), `dryoc_edwards_neon` and `dryoc_has_allocator_api`
  (probed with `build/allocator_probe.rs`).
- `src/lib.rs`: crate-level docs, feature gates, and public module exports.
- `src/unsafe_code.rs`: doc-only module holding the non-test unsafe code
  inventory (its own rustdoc page, kept off the crate root).
- `src/types.rs`: fixed-size byte-array traits and helper types.
- `src/rng.rs`: random byte generation.
- `src/constant_time.rs`: constant-time equality and selection masks, with the
  optimization barrier they pass through.
- `src/protected.rs`: protected memory allocation, locking, guard pages, and
  locked bytes, including the `Allocator` implementation on Rust 1.100+.
- `src/stream.rs`: keystream sinks shared by the ChaCha20 and Salsa20 drivers
  (`Sink`, `InPlace`, `BufferToBuffer`, `Dest`).
- `src/aarch64.rs`: the AArch64 CPU feature tokens (`Neon`, `Sve2`, `Sha2`,
  `Sha3`); compiled for little-endian AArch64 targets, with `Neon` and
  `Sve2` also compiled out under Miri, like `neon.rs`.
- `src/neon.rs`: AArch64 NEON load/store/transpose/XOR helpers shared by the
  `*_neon.rs` kernels.
- `src/x86_64.rs`: the x86-64 CPU feature tokens (`Avx2`, `Avx512`,
  `Avx512Vl`, `Avx512Ifma`, `Avx512IfmaVl`, `Avx512Vbmi2`, `Bmi`, `Bmi2`) and
  the AVX2/AVX-512 load/store/transpose/XOR helpers shared by the
  `*_x86_64.rs` kernels. `Avx512Vl::slow_vector_arithmetic`, recorded when the
  token is constructed, identifies Zen 5, whose two-cycle vector additions make
  general registers faster for a single dependency chain (BLAKE2b, HChaCha20,
  HSalsa20).
- `src/x86.rs`: the CPU feature token (`Sha`) of the kernel that 32-bit x86
  also has.
- `src/wasm32.rs`: WebAssembly `simd128` load/store/transpose/XOR helpers
  shared by the `*_wasm32.rs` kernels. WebAssembly has no runtime feature
  detection, so these kernels are selected at compile time with
  `cfg(all(target_arch = "wasm32", target_feature = "simd128"))` (built with
  `RUSTFLAGS=-Ctarget-feature=+simd128`); other wasm builds use the portable
  code. Test both configurations (see the `wasm` CI job); the cross-backend
  test modules import `wasm_bindgen_test as test` on wasm so their `#[test]`
  functions run under `wasm-bindgen-test-runner`.
- `src/keccak/`: the Keccak sponge behind SHA-3 (`src/sha3.rs`) and the
  SHAKE/TurboSHAKE XOFs (`src/xof.rs`), the multi-state `ParSponge` behind
  ML-KEM and ML-DSA sampling (a `Companion` hash can share its permutations),
  and batched SHAKE256 for SLH-DSA. `permute1` in `mod.rs` chooses the
  single-state permutation, starting from the portable one
  (`keccak_soft.rs`). On x86-64, `keccak_x86_64.rs` chooses among
  `keccak_bmi_x86_64.rs` (the portable one with BMI1 and BMI2),
  `keccak_avx2_x86_64.rs` (four states) and `keccak_avx512_x86_64.rs` (one,
  four or eight), and holds the `round!` macro the vector kernels share. The
  operation order of `round!` and `keccak_soft.rs` is tuned for AMD as well as
  Intel CPUs, so measure both when changing it. WebAssembly has a compile-time
  2-way `simd128` kernel (`keccak_wasm32.rs`). On AArch64 a single state runs
  the lazy-rotation scalar permutation (`keccak_scalar_aarch64.rs`), or on
  Apple CPUs the SHA3-extension kernel (`permute1` chooses). With the SHA3
  extension, several states run a 2-way NEON kernel (`keccak_aarch64.rs`) and
  a 3-way kernel (`keccak3_aarch64.rs`, two NEON states beside one on the
  integer registers); `keccak3_aarch64.rs` is generated by
  `keccak3_aarch64.py` (run it from the repository root after changing it,
  never edit the `.rs` by hand).
- `src/mlkem/`: ML-KEM-768 (FIPS 203) with runtime-selected polynomial
  arithmetic backends (`Arith`); `vec128.rs` holds the twiddle tables shared by
  the 128-bit NEON and WebAssembly kernels, and `test-vectors/` the ML-KEM and
  X-Wing known answers. X-Wing is in `src/classic/crypto_kem_xwing.rs`;
  `src/kem.rs` is the Rustaceous API for both.
- `src/mldsa/`: ML-DSA-65 and ML-DSA-87 (FIPS 204). `arith.rs` holds the
  portable polynomial arithmetic and the `Arith` dispatch to the NEON and
  AVX2/AVX-512 kernels (`mldsa_x86_64.rs` instantiates one set of macros for
  both widths), `sampling.rs` the samplers, and `compact.rs` the bit-sliced,
  constant-time selection of accepted candidates they use for secrets.
- `src/slh_dsa/`: SLH-DSA-SHAKE-128s (FIPS 205), with a typed API in
  `shake_128s.rs` and NIST ACVP known answers in `test-vectors/`.
- `src/wincode_schema.rs`: the `impl_wincode_schema!` macro behind the
  `wincode_0_6` schemas of every Rustaceous `Vec` box; each box lists its
  wire fields in order.
- `src/sha2/`: what SHA-256 and SHA-512 share. `mod.rs` holds the
  `sha2_hasher!` macro that generates both hasher types, and `sha2_soft.rs`
  the portable compression functions and the round constants, which the
  hardware kernels also use. `sha2_x86_64.rs` has the AVX2 and BMI kernels of
  both hashes. `src/sha256/` and `src/sha512/` supply the IV, their other
  kernels and `compress`, which selects one.
- `src/classic/crypto_*_impl.rs`: shared bodies behind pairs of classic
  modules (HMAC, secretbox/box, ChaCha20-Poly1305 and XChaCha20-Poly1305).
- `src/classic/`: libsodium-compatible API modules.
- `src/blake2b/`, `src/poly1305/`, `src/argon2/`, `src/salsa20/`,
  `src/chacha20/`, `src/sha256/`, `src/sha512/`, `src/fe25519/`,
  `src/edwards25519/` (with the precomputed basepoint tables in
  `tables.rs` and arithmetic modulo the basepoint order in `scalar.rs`),
  `src/scalarmult_curve25519.rs`: primitive
  implementations and backend selection. An algorithm directory holds a
  `mod.rs` that selects the backend, plus one file per backend it has, named
  `<algo>_soft.rs` (portable Rust), `<algo>_simd.rs` (nightly portable SIMD),
  `<algo>_neon.rs` (runtime-detected AArch64 NEON/SVE2 intrinsics),
  `<algo>_x86_64.rs` (runtime-detected AVX2/AVX-512 intrinsics),
  `<algo>_x86.rs` (runtime-detected kernels that 32-bit x86 also has),
  `<algo>_wasm32.rs` (compile-time-selected WebAssembly `simd128`
  intrinsics), or `<algo>_aarch64.rs` (AArch64 `asm!` blocks: base integer
  instructions or the runtime-detected `sha2`/`sha3` extensions). Some
  field files break the pattern: `fe25519/fe64_aarch64.rs` is a
  four-limb field (`Fe64`) for the X25519 ladder and the Edwards scalar
  multiplications, beside the five-limb `fe25519_aarch64.rs`, and
  `fe25519/safegcd.rs` is the constant-time Bernstein-Yang inversion used
  on AArch64 and on x86-64 with BMI2. On AArch64 with NEON the X25519 ladder
  runs the step in `fe25519/ladder_aarch64.rs`, which is generated by
  `ladder_aarch64.py` (run it from the repository root after changing it, never
  edit the `.rs` by hand). Ed25519 verification halves its scalars with
  `edwards25519/half_size.rs`. On x86-64 with AVX2 and without AVX-512IFMA, the
  X25519 ladder (`fe25519/ladder_avx2.rs`) and the basepoint multiplication
  (`edwards25519/fixed_base_avx2.rs`) use a four-way field
  (`fe25519/avx2.rs`). With AVX-512IFMA they are `fe25519/ladder_x86_64.rs` and
  `edwards25519/fixed_base_ifma.rs`, built on the macros in `fe25519/ifma.rs`.
  With AVX-512IFMA and AVX-512VL the verification ladder is
  `edwards25519/verify_ifma.rs` and its field arithmetic
  `fe25519/lanes_ifma.rs`, both for public values only.
- `BENCHMARKS.md` and `benchmarks/`: a short libsodium comparison, its chart's
  data (`results.dat`) and the gnuplot script that renders the chart. Keep the
  page to high-level results. `README.md` repeats some of them.
- `src/native_test_util.rs`: safe wrappers over the libsodium FFI calls
  (from the `libsodium-sys-stable` dev-dependency, currently libsodium
  1.0.23) shared by the `dryoc_native_tests` compatibility tests.
- `tests/integration_tests.rs`: public behavior and feature integration.
- `tests/deprecations.rs` and `python/tests/test_deprecations.py`: which X25519
  and Ed25519 calls are deprecated (creating new data) and which must never be
  (reading existing data, loading stored keys, the Classic API). The Python
  warning and the stub's `@deprecated` message must match.
- `fuzz/`: cargo-fuzz target workspace.
- `python/`: PyPI package `dryoc`, built with PyO3 and maturin as one
  extension module (`dryoc._dryoc`) in three wheels per platform:
  `cp311-abi3` (PyO3's `abi3-py311`) for GIL-enabled 3.11 to 3.14,
  `cp314-cp314t` for free-threaded 3.14, and `cp315-abi3.abi3t`
  (`abi3t-py315`), which GIL-enabled and free-threaded 3.15+ both load. It is
  its own Cargo workspace (like `fuzz/`), so root `cargo package` and
  `cargo publish` never include it. `src/` holds the PyO3 code,
  `python/dryoc/` the pure-Python modules and `.pyi` stubs, and `tests/` the
  pytest suite, which reads the vectors in `src/*/test-vectors/`. It uses
  only Rustaceous APIs (plus Classic functions internally where the
  Rustaceous API has no runtime-sized equivalent) and must stay free of
  `unsafe`. Rules:
  - Supported CPython versions follow upstream's support window. When the
    oldest reaches end of life (3.11 in October 2027), raise `abi3-py3XX`,
    `requires-python` (with `uv lock`), the classifiers and the CI test
    versions together, and drop the `cp314t` wheel with 3.14. Add each new
    CPython release to the `python` job in `build-and-test.yml` and to
    `WHEEL_TESTS` in `publish.yml`.
  - Every pyclass is `frozen`. Mutable state (hashers, MACs, streams,
    `Ed25519ph`) goes behind `util::Locked`, which serializes calls without
    deadlocking with the GIL.
  - Inputs are extracted through `util::Buf`: `bytes` is borrowed, every other
    buffer is copied while attached into a zeroizing vector before use, in one
    copy. An exact `bytearray` is copied with `PyByteArray::to_vec`, which
    holds its critical section: it is a mutable exporter that other threads
    can write to while exported on free-threaded builds, and its methods write
    under that lock, so the copy cannot be torn (subclasses may override
    `__buffer__`, so they are not special-cased). Other buffers are copied
    through `PyBuffer<u8>` (byte formats at any strides; other formats once
    `memoryview.cast('B')` makes them bytes, which needs a C-contiguous
    buffer) without a lock; concurrent mutation of those (a `memoryview` of a
    `bytearray`, `array.array`, numpy) is the caller's race, as with `hashlib`.
    The one exception is a non-C-contiguous buffer of a non-byte format
    (`memoryview(array.array('I'))[::2]`), which goes through a `bytearray`
    temporary that is wiped afterwards: PyO3 has no safe C-order copy of an
    untyped buffer, and the bindings stay free of `unsafe`. Anything passed
    into `py.detach` (or `util::maybe_detach`) must be `bytes` or such a copy,
    never a view of a mutable Python buffer.
  - Secret classes keep constant-time `__eq__`, `__hash__ = None` and a
    redacted repr (`util::secret_key_class!` for single-key classes; hand-written
    classes such as key pairs and `kx.SessionKeys` do the same).
  - The module declares `gil_used = false`. Keep that valid: no global mutable
    state other than `PyOnceLock` caches.

## Dependency Policy

- Avoid adding dependencies unless they replace a substantial local maintenance
  burden or are standard, audited choices in Rust cryptography.
- Dependency changes should be justified in the PR description and tested across
  the relevant feature matrix.
- Keep optional dependencies feature-gated when they only support optional APIs.

## Documentation

- Public API changes need rustdoc updates in the affected module.
- Keep Classic API docs aligned with the corresponding libsodium concept.
- README changes should reflect only user-visible behavior, feature flags, or
  support status.
