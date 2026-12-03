# SLH-DSA-SHAKE-128s benchmark

Run from the repository root with a C compiler, `pkg-config`, and OpenSSL 3.5
or later. To select a particular OpenSSL build, set `PKG_CONFIG_PATH` to the
directory containing its `libcrypto.pc`. On Linux, also select the same shared
library at run time before invoking Cargo:

```sh
export LD_LIBRARY_PATH="$(pkg-config --variable=libdir libcrypto)${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
```

```sh
cargo run --release --manifest-path benchmarks/slh-dsa/Cargo.toml
cargo run --release --manifest-path benchmarks/slh-dsa/Cargo.toml -- --interop-only
```

This standalone Cargo workspace links `libcrypto`. It uses the OpenSSL
default provider and checks raw-key interoperability and cross-verification
in both directions with empty and binary contexts before timing.

Key generation uses each library's production RNG. Signing uses hedged mode
and preallocated output buffers. Both verifiers read the same valid signature
for each message. Timed EVP calls include per-call context allocation,
initialization, and cleanup. Provider loading, key import and export, and
result-key destruction are outside the measurement.

On Linux, use `taskset` to keep the entire harness on an otherwise idle core.
Run with optimized builds and record the CPU, operating system, compiler
versions, build flags, dryoc revision, and OpenSSL build. The harness reports
the median and range of seven batch averages with alternating library order.
For example, a ratio of `1.30×` means dryoc took about 77% of OpenSSL's time.

These measurements are from dryoc
[`bdf2fd7`](https://github.com/brndnmtthws/dryoc/commit/bdf2fd7bd64db1bfd8521587c768fcfa4e3f8561).
That revision batched WOTS+ chains during leaf generation but predates the
fixed-input SHAKE256 kernels and FORS batching. Do not use the stack
measurements to size stacks for another revision.

## Apple M3 Max result

macOS 27.2.1, rustc 1.100.1, release profile, OpenSSL 4.1.0 default provider.
The process ran without CPU affinity.

| Workload | dryoc (µs/op) | OpenSSL (µs/op) | OpenSSL/dryoc |
| --- | ---: | ---: | ---: |
| Key generation | 32,571 | 47,764 | 1.47× |
| Sign 32 B | 268,577 | 357,147 | 1.33× |
| Sign 1 KiB | 268,555 | 356,833 | 1.33× |
| Sign 1 MiB | 271,222 | 360,548 | 1.33× |
| Verify 32 B | 478 | 338 | 0.71× |
| Verify 1 KiB | 479 | 380 | 0.79× |
| Verify 1 MiB | 2,189 | 1,432 | 0.65× |

The initial single-state build took about 68 ms for key generation and 521 ms
to sign 32 bytes. Batching the WOTS+ chains accounts for most of the speedup.

## Cortex-M4 stack usage

A release build on Rust 1.89 for `thumbv7em-none-eabihf` ran under QEMU 11.1.4
on `mps2-an386`, with no crate features and a test-only custom RNG. A stack
paint probe recorded 1,864 bytes for key generation, 2,056 for signing, and
1,808 for verification. The probe kept the caller's signature buffer in
static RAM. These are stack bytes touched in that build.
