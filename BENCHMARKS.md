# Benchmarks

dryoc measured against libsodium on the same machine, in the same process, on
the same buffers. Two machines: an Intel Xeon 6975P-C (Granite Rapids,
AVX-512/IFMA) and an Arm Neoverse V3 (NEON, SVE2, SHA-2/SHA-3 extensions), both
against libsodium 1.0.22. The [environment table](#environment) covers the
original comparisons; the [Intel tuning results](#x25519-and-secretstream-on-intel)
use a newer build, and the [SHA-3 results](#sha-3-on-apple-silicon) are from
an Apple M3 Max. The timings are not portable performance guarantees.

The [SLH-DSA-SHAKE-128s benchmark](benchmarks/slh-dsa/README.md) compares
key generation, hedged signing, and verification against OpenSSL in a
separate Cargo workspace.

## Headline

On the Xeon 6975P-C (at `f33b8f8`, same pinning/median), dryoc's runtime-detected AVX2/AVX-512
kernels beat libsodium 1.0.22 on every workload with `-Ctarget-cpu=native`,
and on everything but the memory-bound Argon2id 1 MiB row (plus the opt-in
portable-SIMD BLAKE2b row, which needs native to lead) with no build flags.
Argon2id has become faster since; see
[Argon2id memory costs on Intel](#argon2id-memory-costs-on-intel).

| Workload | dryoc | libsodium | dryoc vs libsodium |
| --- | ---: | ---: | ---: |
| Poly1305, 1 MiB | `19,087 MB/s` | `4,451 MB/s` | `4.29x faster` |
| Poly1305, 16 KiB | `17,842 MB/s` | `4,380 MB/s` | `4.07x faster` |
| XSalsa20-Poly1305 secretbox, 1 MiB | `4,533 MB/s` | `1,676 MB/s` | `2.71x faster` |
| XSalsa20-Poly1305 secretbox, 1 KiB | `2,678 MB/s` | `820 MB/s` | `3.27x faster` |
| Argon2id, `t=2 m=64 KiB` | `4,446 MB/s` | `3,628 MB/s` | `1.23x faster` |
| Argon2id, `t=2 m=1 MiB` | `6,396 MB/s` | `5,813 MB/s` | `1.10x faster` |
| BLAKE2b, 694,200 B (portable SIMD) | `486,884 ns` | `611,619 ns` | `1.26x faster` |
| BLAKE2b, 694,200 B (default) | `523,856 ns` | `611,391 ns` | `1.17x faster` |

On the Neoverse V3, dryoc leads on every default-backend row below with and without
`-Ctarget-cpu=native`. The opt-in portable-SIMD BLAKE2b backend is slower
than libsodium in both builds. The table below uses native flags.

| Workload | dryoc | libsodium | dryoc vs libsodium |
| --- | ---: | ---: | ---: |
| Poly1305, 1 MiB | `7,170 MB/s` | `1,968 MB/s` | `3.64x faster` |
| Poly1305, 16 KiB | `6,943 MB/s` | `1,967 MB/s` | `3.53x faster` |
| XSalsa20-Poly1305 secretbox, 1 MiB | `2,680 MB/s` | `671 MB/s` | `3.99x faster` |
| XSalsa20-Poly1305 secretbox, 1 KiB | `1,648 MB/s` | `619 MB/s` | `2.66x faster` |
| Argon2id, `t=2 m=64 KiB` | `4,031 MB/s` | `1,424 MB/s` | `2.83x faster` |
| Argon2id, `t=2 m=1 MiB` | `5,051 MB/s` | `1,666 MB/s` | `3.03x faster` |
| BLAKE2b, 694,200 B (default) | `420,458 ns` | `598,107 ns` | `1.42x faster` |
| BLAKE2b, 694,200 B (portable SIMD) | `792,793 ns` | `597,842 ns` | `1.33x slower` |
| ML-KEM-768 decapsulation | `7,051 ns` | `24,315 ns` | `3.45x faster` |
| X-Wing decapsulation | `35,318 ns` | `86,736 ns` | `2.46x faster` |

Part of the Argon2id margin is libsodium's: 1.0.22 always picks its NEON
block compression on AArch64, which is slower than 1.0.18's portable code on
this core; see [Password Hashing: Argon2id](#password-hashing-argon2id).

![dryoc speedup over libsodium by workload on both machines](benchmarks/speedup.svg)

![Single-thread throughput on the Xeon, log scale](benchmarks/throughput-x86_64.svg)

![Single-thread throughput on the Neoverse V3, log scale](benchmarks/throughput-aarch64.svg)

On the Xeon, the Poly1305, Salsa20, Argon2 and BLAKE2b kernels are picked at
runtime. On the Neoverse V3 the SVE2 Salsa20/Argon2 and the ML-KEM NEON and
SHA3-extension kernels are; the Poly1305 block loops and BLAKE2b rounds are
baseline `asm!`, picked at compile time. None of the runtime kernels needs
`-Ctarget-cpu=native`; see [Without `target-cpu=native`](#without-target-cpunative).
Only the BLAKE2b portable-SIMD rows need the `simd_backend,nightly` build, and
on the Xeon that row also needs `target-cpu=native` to lead.

## Environment

| Item | Intel Xeon 6975P-C | Arm Neoverse V3 |
| --- | --- | --- |
| Machine | Cloud VM (c8i.8xlarge), 32 vCPUs, pinned to one core with `taskset -c 7` | Cloud VM, 64 vCPUs |
| CPU | Intel Xeon 6975P-C (Granite Rapids; AVX2, AVX-512F/VL, AVX-512 IFMA) | Arm Neoverse V3 r0p1 (NEON, SVE/SVE2, `sha2`, `sha3`, `sha512`) |
| Architecture | `x86_64-unknown-linux-gnu` | `aarch64-unknown-linux-gnu` |
| OS | Debian 13, Linux `6.12.107+deb13-cloud-amd64` | Debian 13, Linux `6.12.118+deb13-cloud-arm64` |
| Rust | `rustc 1.100.0-nightly (5ceaf6608 2026-09-25)` | `rustc 1.102.0-nightly (137d1d494 2026-11-22)` |
| Cargo | `cargo 1.100.0-nightly (3d7cf6e93 2026-09-25)` | `cargo 1.102.0-nightly (ae8f06eb4 2026-11-21)` |
| Target CPU | `native` unless stated otherwise | `native` unless stated otherwise |
| dryoc revision | `f33b8f8` (#194) | `d653d98` (`src/` tree `1916bb2e4d08`), measured 2026-12-05 |
| libsodium | `1.0.22`, statically linked from the `libsodium-sys-stable 1.24.0` bundled source, built with its default flags | `1.0.22`, statically linked from `libsodium-sys-stable 1.24.6` with its default C flags |
| Sampling | pinned to one core with `taskset -c 7`, median of three runs | pinned to one core with `taskset -c 7`, median of three runs |

```sh
export RUSTFLAGS="-Ctarget-cpu=native"

# Default backends and same-process libsodium baselines.
taskset -c 7 cargo +nightly bench --lib --features nightly -- _bench

# Also measure the portable-SIMD implementations.
taskset -c 7 cargo +nightly bench --lib --features simd_backend,nightly -- _bench
```

Each configuration ran three times on core 7, both with the flag above and
with `RUSTFLAGS` unset. Tables use medians of the three `ns/iter` readings;
MB/s is decimal and is calculated from those medians. The main Arm tables were
measured before the X25519 and secretstream benchmarks were added; the library
code was identical. Of the 146 rows in that four-build comparison, 132 had
less than 1% spread (max/min − 1) and 141 had less than 2%. The
noisiest was the default 64-byte Poly1305 implementation in the native SIMD-enabled build (27.4%).
On the Xeon rerun every Poly1305,
secretbox, BLAKE2b and KEM row was within 0.6%; the noisiest fresh rows were
Poly1305 1 MiB (3.6%) and Argon2id 1 MiB (dryoc 2.5%, libsodium 1.3%).
Ratios rounding to `1.00x`–`1.03x` are within that noise.

Charts render from
[`benchmarks/results-x86_64.dat`](benchmarks/results-x86_64.dat) and
[`benchmarks/results-aarch64.dat`](benchmarks/results-aarch64.dat) via
[`benchmarks/charts.gp`](benchmarks/charts.gp); regenerate with
`gnuplot -c benchmarks/charts.gp`.

Each `*_bench` has a `libsodium_*_bench` twin in the same module running the
matching libsodium function on the same sizes after `sodium_init()`, so
libsodium uses its own runtime-selected code. `RUSTFLAGS` doesn't affect the C
library; its numbers matched within noise across builds.

Kernels picked at runtime on each CPU:

| Algorithm | dryoc kernel, Xeon 6975P-C | libsodium 1.0.22, Xeon | dryoc kernel, Neoverse V3 | libsodium, Neoverse V3 |
| --- | --- | --- | --- | --- |
| Poly1305 | AVX-512 IFMA, 3x44-bit limbs, two chains for long runs (`poly1305_x86_64`) | `sse2` (Poly1305-donna) | `asm!` radix-2^64 block loops on the integer multipliers, four Horner lanes for runs of at least 384 bytes (`poly1305_aarch64`) | `donna` (64-bit, 3x44-bit limbs) |
| Salsa20 (secretbox) | AVX-512F/VL 16-block lane set (`salsa20_x86_64`) | `xmm6int` AVX2 | SVE2 `xar` 4-block vector set plus scalar blocks in the same `asm!` block, with secretbox's Poly1305 in that block too (`salsa20_neon`) | `ref` (scalar) |
| Argon2 block mixing | AVX-512F (`argon2_x86_64`) | `avx512f` | SVE2 `asm!`, three states in vectors beside five on the integer registers (`argon2_neon`) | `neon` |
| BLAKE2b | AVX-512VL `vprorq` rotations on a 256-bit lane set (`blake2b_x86_64`), or portable SIMD with `simd_backend,nightly` | `avx2` | scalar `asm!` rounds (`blake2b_aarch64`), or portable SIMD with `simd_backend,nightly` | `ref` (scalar) |
| ML-KEM-768 and X-Wing | AVX2 NTT/multiply-add (`mlkem_x86_64`), 4-way AVX2 Keccak | reference C + reference Keccak | NEON NTT/multiply-add, 3-way (`keccak3_aarch64`) or 2-way SHA3-extension Keccak, X25519 ladder with four-limb integer doubling and paired NEON differential addition | reference C + reference Keccak |

libsodium 1.0.22 has AArch64 NEON code only for Argon2 here; its
Poly1305/Salsa20/BLAKE2b Neoverse V3 rows are portable C. Confirmed with `nm`
on the bench binary: donna Poly1305, `ref` Salsa20 and BLAKE2b behind the
pick-best selectors, plus `argon2_fill_segment_neon` — and nothing else for
these four. On the Xeon the same check finds donna/`sse2` Poly1305,
`ref`/`sse2`/`xmm6int_avx2` Salsa20, `ref`/`avx2`/`avx512f` Argon2 and
`ref`/`sse41`/`avx2` BLAKE2b. Its ML-KEM is reference C with reference Keccak;
the SHA3-extension Keccak in the 1.0.22 source isn't in the binary.

## One-Time Authentication: Poly1305

Authenticate fixed-size messages (`Poly1305::new`, `update`,
`finalize_to_array`); libsodium rows call `crypto_onetimeauth_poly1305`.

### Intel Xeon 6975P-C

| Message size | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B | `31.28 ns/iter` | `2,046 MB/s` | `44.71 ns/iter` | `1,431 MB/s` | `1.43x faster` |
| 1 KiB | `111.75 ns/iter` | `9,163 MB/s` | `267.76 ns/iter` | `3,824 MB/s` | `2.40x faster` |
| 16 KiB | `918.26 ns/iter` | `17,842 MB/s` | `3,740.46 ns/iter` | `4,380 MB/s` | `4.07x faster` |
| 1 MiB | `54,935.39 ns/iter` | `19,087 MB/s` | `235,565.14 ns/iter` | `4,451 MB/s` | `4.29x faster` |

The scalar backend holds the accumulator in three 44-bit limbs and hands full
blocks to a runtime-detected bulk path: AVX2/AVX-512F lanes in 5x26-bit limbs,
or 3x44-bit lanes with `vpmadd52luq`/`vpmadd52huq` on `avx512ifma`. Each bulk
kernel runs a chunk as independent Horner lanes folded with one power of `r`
per block, bit-identical to serial evaluation, with data-independent
execution. libsodium 1.0.22 has no AVX2/AVX-512 Poly1305 and tops out at SSE2.

The 64-byte row uses no bulk path on either side (IFMA needs 256 bytes); the
gap is the scalar `u128` 3-limb multiply against the 32-bit limbs libsodium
picks on x86-64.

### Arm Neoverse V3

| Message size | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B | `22.67 ns/iter` | `2,823 MB/s` | `39.97 ns/iter` | `1,601 MB/s` | `1.76x faster` |
| 1 KiB | `210.40 ns/iter` | `4,867 MB/s` | `527.02 ns/iter` | `1,943 MB/s` | `2.50x faster` |
| 16 KiB | `2,359.68 ns/iter` | `6,943 MB/s` | `8,330.22 ns/iter` | `1,967 MB/s` | `3.53x faster` |
| 1 MiB | `146,248.30 ns/iter` | `7,170 MB/s` | `532,744.00 ns/iter` | `1,968 MB/s` | `3.64x faster` |

Here the block loops are `asm!` on the integer multipliers in radix 2^64: ten
`mul`/`umulh` per block versus eighteen for 3x44-bit limbs. Runs of 384 bytes
or more split into four lanes that overlap to multiplier throughput, then join
with powers of `r`, bit-identical to serial; shorter runs take the one-lane
loop. Control flow and memory access depend only on length. This replaced the
NEON 5x26-bit kernel (`270.70` / `161,823.55 ns/iter` at 1 KiB / 1 MiB), whose
key-power setup cost more than the four-lane join.

The portable-SIMD backend (`poly1305_simd`) is test-only on x86-64/AArch64 —
slower than the target kernels. For reference with `simd_backend,nightly` and
`target-cpu=native` at 1 MiB: ~`1,120 MB/s` on the Xeon and ~`2,518 MB/s`
on the Neoverse V3. On Arm it leads libsodium from 1 KiB up, but the native
`asm!` reaches 2.8× its throughput at 1 MiB.

References: [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439),
[Improved SIMD Implementation of Poly1305, ePrint 2019/842](https://eprint.iacr.org/2019/842.pdf),
and [poly1305-donna](https://github.com/floodyberry/poly1305-donna).

## Secretbox: XSalsa20-Poly1305

`crypto_secretbox_detached` into a preallocated buffer plus tag — the combined
XSalsa20 + Poly1305 path behind secretbox and `crypto_box`. libsodium rows
call `crypto_secretbox_detached` on the same buffers.

### Intel Xeon 6975P-C

| Message size | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B | `256.60 ns/iter` | `249 MB/s` | `356.66 ns/iter` | `179 MB/s` | `1.39x faster` |
| 1 KiB | `382.36 ns/iter` | `2,678 MB/s` | `1,249.26 ns/iter` | `820 MB/s` | `3.27x faster` |
| 16 KiB | `3,754.75 ns/iter` | `4,364 MB/s` | `10,442.87 ns/iter` | `1,569 MB/s` | `2.78x faster` |
| 1 MiB | `231,302.05 ns/iter` | `4,533 MB/s` | `625,743.70 ns/iter` | `1,676 MB/s` | `2.71x faster` |

Keystream comes from a runtime-detected lane set: eight blocks per `ymm` set
(AVX2), sixteen per `zmm` set (AVX-512F), with a `vprold`/32-register AVX-512VL
variant for short tails. Lane `i` holds block `counter + i`, so rounds are
plain lane arithmetic transposed once before the XOR; the tag uses the
Poly1305 kernel above. The 64-byte row is mostly fixed HSalsa20 + first-block
cost on both sides.

`simd_backend` doesn't change this path (the portable-SIMD Salsa20 set is
slower and test-only): `256.68` / `383.78` / `3,782.47` / `232,404.25
ns/iter`, within noise.

### Arm Neoverse V3

| Message size | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 B | `177.73 ns/iter` | `360 MB/s` | `228.62 ns/iter` | `280 MB/s` | `1.29x faster` |
| 1 KiB | `621.51 ns/iter` | `1,648 MB/s` | `1,653.57 ns/iter` | `619 MB/s` | `2.66x faster` |
| 16 KiB | `6,980.94 ns/iter` | `2,347 MB/s` | `24,476.56 ns/iter` | `669 MB/s` | `3.51x faster` |
| 1 MiB | `391,218.10 ns/iter` | `2,680 MB/s` | `1,562,083.90 ns/iter` | `671 MB/s` | `3.99x faster` |

Detection picks the SVE2 kernel: a four-block vector set (`add`+`xar`+`xar`
per quarter round) with scalar blocks on the integer pipes in the same `asm!`
block. Secretbox's Poly1305 for each 320-byte chunk runs in that block too, on
the multipliers Salsa20 leaves idle — one pass for keystream, XOR and tag. The
NEON and NEON+`sha3` kernels cover cores without SVE2. libsodium has only
scalar `ref` Salsa20 + 64-bit donna here. The 64-byte row is fixed HSalsa20 +
two blocks; dryoc interleaves the two on the integer registers.

With `simd_backend,nightly`, the same native secretbox path measured `176.97` /
`625.06` / `6,974.23` / `390,377.10 ns/iter` at the four message sizes.

## Password Hashing: Argon2id

Fixed 32-byte password, 16-byte salt, 32-byte output, `t=2`, `p=1`.
Throughput is `t * m` block bytes per second; libsodium rows use the same
parameters.

### Intel Xeon 6975P-C

| Memory cost | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | `29,483.97 ns/iter` | `4,446 MB/s` | `36,131.62 ns/iter` | `3,628 MB/s` | `1.23x faster` |
| 1 MiB | `327,890.05 ns/iter` | `6,396 MB/s` | `360,764.35 ns/iter` | `5,813 MB/s` | `1.10x faster` |

Both run AVX-512F block compression. dryoc holds two 16-word states per vector
and rotates with `vprorq`; indexing and scheduling are shared portable code.
The 1 MiB row is memory-bound and the noisiest here: 327.9–328.3 µs vs
360.5–362.2 µs across three native runs.

With `simd_backend,nightly` these rows barely move (`33,843.92` /
`330,041.90 ns/iter`): the AVX-512 kernel wins over the portable-SIMD mixer.

### Arm Neoverse V3

| Memory cost | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | `32,518.26 ns/iter` | `4,031 MB/s` | `92,064.37 ns/iter` | `1,424 MB/s` | `2.83x faster` |
| 1 MiB | `415,175.70 ns/iter` | `5,051 MB/s` | `1,258,872.70 ns/iter` | `1,666 MB/s` | `3.03x faster` |

dryoc runs the SVE2 kernel: each pass (rows, then columns) is one `asm!` block
with three of eight 16-word states in vectors and five on the integer
registers, so both pipes stay busy. A vector `G` is `add`/`umullb`/`adr`/`xar`.

libsodium 1.0.22 runs NEON compression here. Its 64 KiB and 1 MiB
times were `92.06 µs` and `1.26 ms`, respectively. In an earlier run on a
different Neoverse V3 VM, libsodium 1.0.18's portable code measured `63.41 µs`
and `826.50 µs`; those figures are not a same-session version comparison.

The no-flags default dryoc build is within 1.9% of native at both memory
costs. Enabling `simd_backend,nightly` adds about 8–9 µs per hash with native
flags and 17–18 µs without them. It also changes the BLAKE2b implementation
used outside the memory fill (see below).

## Generic Hashing: BLAKE2b

Hash 694,200 bytes to 64 bytes (`State::init`, `update`, `finalize`);
libsodium rows call `crypto_generichash_blake2b` on the same buffer.

### Intel Xeon 6975P-C

| Implementation | Feature set | Time | vs libsodium | vs default |
| --- | --- | ---: | ---: | ---: |
| libsodium `avx2` | – | `611,391.20 ns/iter` | `1.00x` | `1.17x slower` |
| Default (AVX-512VL kernel) | `nightly` | `523,855.90 ns/iter` | `1.17x faster` | `1.00x` |
| Portable SIMD | `simd_backend,nightly` | `486,883.65 ns/iter` | `1.26x faster` | `1.08x faster` |
| Portable scalar (`compress_portable`) | `nightly`, before the kernel | `663,811.90 ns/iter` | `1.08x slower` | `1.27x slower` |

The default backend compresses through a runtime-detected kernel: the 16-word
state as four `ymm` rows, one lane-wise `G` per step, messages via the
reference AVX2 unpack/align/blend schedule. The AVX2 variant rotates with
shuffles that fight the message shuffles for the shuffle port (+3–4% over
libsodium); the AVX-512VL variant rotates with one `vprorq` each, which opens
the gap. The scalar row is the same bench from before the kernel.

Portable SIMD is still 7% faster with `target-cpu=native` (LLVM emits `vprolq`,
and compression inlines into `update` instead of a per-block
`#[target_feature]` call). It stays opt-in: it needs nightly, and on the
baseline target it lowers to SSE2 width and loses to the default.

### Arm Neoverse V3

| Implementation | Feature set | Time | vs libsodium | vs default |
| --- | --- | ---: | ---: | ---: |
| libsodium `ref` | – | `598,106.90 ns/iter` | `1.00x` | `1.42x slower` |
| Default (`asm!` rounds) | `nightly` | `420,458.05 ns/iter` | `1.42x faster` | `1.00x` |
| Portable SIMD | `simd_backend,nightly` | `792,792.70 ns/iter` | `1.33x slower` | `1.89x slower` |

The default here is scalar `asm!`: each `G` step is `ror`+`eor` with a rotated
operand (two dependent instructions, not three), message words loaded at
immediate offsets so state stays in registers. It delivered 1.42× the
throughput of libsodium’s `ref` implementation with native flags.

The portable-SIMD backend took `792,792.70 ns/iter` with native flags and
`1,402,285.20 ns/iter` without. That is 1.89× and 3.37× the time of the
respective default builds; the default is faster on this CPU.

## SHA-3 on Apple silicon

SHA-3, SHAKE and TurboSHAKE permute one Keccak state at a time. On an Apple
M3 Max the SHA3-extension kernel does that faster than the scalar permutation
even with its second half idle, so Apple targets use it. Neoverse V3 is the
other way around and keeps the scalar permutation. ML-KEM and ML-DSA gain where
they hash or sample a single state; their batched sampling is unchanged.

Medians of three alternating runs per revision, `RUSTFLAGS` unset, without CPU
affinity. Before is `769cbf2`; after is `5272548` (`src/` tree `b63cb086a958`). macOS
27.3.1, `rustc 1.102.0-nightly (5989b83b1)`, bundled libsodium 1.0.23
(`libsodium-sys-stable` 1.25.0), which uses its own SHA3-extension Keccak here.
All spreads were below 1.5%.

| Operation | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: |
| SHA3-256, 64 B | 230.39 ns | 141.40 ns | 1.63× | 144.19 ns | 1.02× |
| SHA3-256, 16 KiB | 26,452.76 ns | 16,625.62 ns | 1.59× | 16,800.64 ns | 1.01× |
| ML-KEM-768 key generation | 6,627.46 ns | 5,787.98 ns | 1.15× | 9,948.02 ns | 1.72× |
| ML-KEM-768 encapsulation | 6,005.96 ns | 5,800.60 ns | 1.04× | 11,568.44 ns | 1.99× |
| ML-KEM-768 decapsulation | 6,498.67 ns | 6,372.40 ns | 1.02× | 12,986.46 ns | 2.04× |
| ML-DSA-65 signing, 16 cases | 1,077.43 µs | 999.68 µs | 1.08× | – | – |
| ML-DSA-87 signing, 16 cases | 1,576.92 µs | 1,416.28 µs | 1.11× | – | – |

```sh
cargo +nightly bench --lib --features nightly -- sha3::benches crypto_kem_mlkem768 mldsa::bench
```

## Key Encapsulation: ML-KEM-768 and X-Wing

`classic::crypto_kem_mlkem768` / `crypto_kem_xwing`: seed keygen,
deterministic encapsulation, valid-ciphertext decapsulation, against
libsodium 1.0.22 (1.0.18 has no KEM). Same pinning/median method as above.

At `f33b8f8` the Xeon build used AVX2 polynomial arithmetic, 4-way AVX2 Keccak
and portable five-limb X25519; libsodium used reference C and reference Keccak (the
1.0.22 SHA3-extension Keccak isn't in the binary). On the Neoverse V3 dryoc
uses NEON polynomial arithmetic and the SHA3-extension Keccak kernels. Its
X25519 ladder pairs integer doubling with NEON differential addition. X-Wing
also needs an X25519 public key at keygen, an exchange and public key at
encapsulation and decapsulation, and ML-KEM key regeneration at decapsulation.

### Intel Xeon 6975P-C

| Operation | dryoc | libsodium | dryoc vs libsodium |
| --- | ---: | ---: | ---: |
| ML-KEM-768 key generation | `16,273 ns` | `26,127 ns` | `1.61x faster` |
| ML-KEM-768 encapsulation | `15,927 ns` | `30,715 ns` | `1.93x faster` |
| ML-KEM-768 decapsulation | `16,994 ns` | `36,593 ns` | `2.15x faster` |
| X-Wing key generation | `26,761 ns` | `39,761 ns` | `1.49x faster` |
| X-Wing encapsulation | `51,600 ns` | `76,903 ns` | `1.49x faster` |
| X-Wing decapsulation | `63,988 ns` | `109,610 ns` | `1.71x faster` |

With `simd_backend,nightly` the same kernels measured faster here (ML-KEM
`9,088` / `9,662` / `10,733 ns`, X-Wing `19,238` / `45,150` / `51,384 ns`).
There is no portable-SIMD ML-KEM/Keccak backend, so both builds run the same
kernels; why they differ hasn't been profiled.

### Arm Neoverse V3

| Operation | dryoc | libsodium | dryoc vs libsodium |
| --- | ---: | ---: | ---: |
| ML-KEM-768 key generation | `5,842 ns` | `17,510 ns` | `3.00x faster` |
| ML-KEM-768 encapsulation | `5,963 ns` | `20,397 ns` | `3.42x faster` |
| ML-KEM-768 decapsulation | `7,051 ns` | `24,315 ns` | `3.45x faster` |
| X-Wing key generation | `12,853 ns` | `28,553 ns` | `2.22x faster` |
| X-Wing encapsulation | `30,533 ns` | `64,834 ns` | `2.12x faster` |
| X-Wing decapsulation | `35,318 ns` | `86,736 ns` | `2.46x faster` |

X-Wing encapsulation and decapsulation take `30.53 µs` and `35.32 µs`
respectively. Both derive the X25519 shared secret and public key with one
field inversion; decapsulation also regenerates the ML-KEM key.

## Ed25519 point validation

`crypto_core_ed25519_is_valid_point` and `crypto_sign_ed25519_pk_to_curve25519`
check that a point lies in the prime-order subgroup. The check now halves the point
and tests a quartic residue instead of multiplying by the group order; libsodium
1.0.23 uses the same method. Signature verification does not run this check.

Medians of three alternating runs per revision with `RUSTFLAGS` unset, on core 7 on
the Linux machines and without CPU affinity on macOS. Before is `769cbf2`; after is
`5487d5f` (`src/` tree `0fe90f4183ee`). Bundled libsodium 1.0.23 (`libsodium-sys-stable`
1.25.0). The compilers were `rustc 1.102.0-nightly` `5989b83b1` (M3) and `d25cb0721`
(V3), and `rustc 1.103.0-nightly` `86e1353db` (Xeon). All spreads were below 0.5%.

| Operation | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Point validation, Apple M3 Max | 16,625.53 ns | 8,502.26 ns | 1.96× | 9,726.99 ns | 1.14× |
| Point validation, Neoverse V3 | 23,278.87 ns | 10,834.90 ns | 2.15× | 17,647.67 ns | 1.63× |
| Point validation, Xeon 6975P-C | 22,052.84 ns | 9,735.06 ns | 2.27× | 15,635.75 ns | 1.61× |
| Public key to X25519, Apple M3 Max | 17,670.05 ns | 9,586.73 ns | 1.84× | 10,786.87 ns | 1.13× |
| Public key to X25519, Neoverse V3 | 24,327.31 ns | 11,891.20 ns | 2.05× | 19,129.68 ns | 1.61× |
| Public key to X25519, Xeon 6975P-C | 23,792.67 ns | 11,536.18 ns | 2.06× | 17,096.26 ns | 1.48× |

```sh
cargo +nightly bench --lib --features nightly -- \
    crypto_core::benches::ed25519 crypto_core::benches::libsodium_ed25519
```

## Ed25519 signature verification

Verification now decodes `R` and checks an equivalent equation with scalars
typically half as long. This roughly halves the number of point doublings.
AArch64 and x86-64 with AVX-512IFMA and AVX-512VL compute the square roots for
`R` and the public key together. The x86-64 vector path also processes all four
point coordinates in parallel.

Medians of three alternating runs per revision with `RUSTFLAGS` unset, on core 7 on
the Linux machines and without CPU affinity on macOS. Before is `d866cc5` plus these
benches; after is the change that added this section. Each verification benchmark
cycles through 256 signatures of a 64-byte message. Bundled libsodium 1.0.23 (`libsodium-sys-stable`
1.25.0). The compilers were `rustc 1.102.0-nightly` `5989b83b1` (M3) and `d25cb0721`
(V3), and `rustc 1.103.0-nightly` `528ecff3e` (Xeon). Spreads were at most 0.3% on the
Linux machines and 3.5% on the M3.

| CPU | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Apple M3 Max | 20,537.72 ns | 16,328.82 ns | 1.26× | 27,887.00 ns | 1.71× |
| Neoverse V3 | 28,301.86 ns | 21,475.43 ns | 1.32× | 40,294.73 ns | 1.88× |
| Xeon 6975P-C | 29,779.98 ns | 15,388.09 ns | 1.94× | 39,535.36 ns | 2.57× |
| Xeon 6975P-C, IFMA verification disabled | 29,779.98 ns | 24,343.53 ns | 1.22× | 39,535.36 ns | 1.62× |

The last row isolates the BMI2 fallback on the same Xeon. Signing took 5.06 µs
on the M3 (libsodium 8.02 µs), 6.58 µs on the V3 (10.99 µs) and 5.96 µs on the
Xeon (10.72 µs).

```sh
cargo +nightly bench --lib --features nightly -- crypto_sign_ed25519::benches
```

## Argon2id memory costs on Intel

The AVX-512 kernel now runs all eight 16-word states at once in registers, both
x86-64 kernels prefetch the next reference block, the first pass zeroes each block
right before computing it instead of zeroing the whole region up front, and on Linux
the region asks for transparent huge pages. `t=2`, `p=1`; dryoc's times include wiping
the region afterwards, which libsodium does not do.

Medians of three alternating runs per revision on the Xeon 6975P-C with `RUSTFLAGS`
unset, on core 7. Before is `769cbf2` plus the 8 and 64 MiB benches; after is `1e1fbae`
(`src/` tree `a393be62e6e4`). Bundled libsodium 1.0.23 (`libsodium-sys-stable` 1.25.0).
The compiler was `rustc 1.103.0-nightly` `86e1353db`. Spreads were below 0.7%, except 64
KiB libsodium (2.9%) and 64 MiB (dryoc 5.8%, libsodium 2.1%).

| Memory cost | Before | After | Before / after | libsodium | libsodium / after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | 31.21 µs | 23.17 µs | 1.35× | 35.87 µs | 1.55× |
| 1 MiB | 360.52 µs | 219.07 µs | 1.65× | 358.21 µs | 1.64× |
| 8 MiB | 3.47 ms | 2.07 ms | 1.67× | 2.88 ms | 1.39× |
| 64 MiB | 35.50 ms | 24.11 ms | 1.47× | 28.10 ms | 1.17× |

That machine backs every large allocation with huge pages
(`/sys/kernel/mm/transparent_hugepage/enabled` is `always`). Many distributions
default to `madvise`, where only programs that ask get them and libsodium doesn't. For
both settings, medians of three runs of `crypto_pwhash` with one library per process
(`rustc 1.101.0`):

| Setting | Memory cost | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `always` | 8 MiB | 3.47 ms | 2.08 ms | 1.67× | 2.89 ms | 1.39× |
| `always` | 64 MiB | 34.45 ms | 23.51 ms | 1.47× | 27.00 ms | 1.15× |
| `always` | 256 MiB | 243.76 ms | 152.67 ms | 1.60× | 153.81 ms | 1.01× |
| `madvise` | 8 MiB | 3.52 ms | 2.08 ms | 1.69× | 3.48 ms | 1.67× |
| `madvise` | 64 MiB | 51.51 ms | 23.64 ms | 2.18× | 34.91 ms | 1.48× |
| `madvise` | 256 MiB | 321.57 ms | 150.93 ms | 2.13× | 195.63 ms | 1.30× |

With both libraries held to AVX2 on the same machine (`always`), dryoc went from
1.07× libsodium's speed to 1.20× at 64 KiB, 0.97× to 1.17× at 1 MiB, 0.86× to 1.15× at 8
MiB, 0.79× to 1.05× at 64 MiB and 0.68× to 0.99× at 256 MiB. The memory handling also
applies to AArch64, where it gains 1–2% on the Apple M3 Max and 1–3% on the
Neoverse V3.

```sh
cargo +nightly bench --lib --features nightly -- argon2id
```

## X25519 and secretstream on Intel

With `-Ctarget-cpu=native`, X25519 public-key derivation took 4.68 µs, down
from 8.90 µs. The AVX-512IFMA implementation computes the odd and even
basepoint sums together. For shared-secret computation, it groups independent
field products within each ladder step. Both operations use fixed-count divsteps
for the final inversion on BMI2. X-Wing uses X25519, so the tables also show
the effect on key generation, encapsulation and decapsulation.
Short secretstream pushes generate the MAC key, tag block and payload keystream
in one four-block ChaCha20 run. The 16 KiB path did not measurably improve.

Both revisions ran on one Xeon 6975P-C instance (`c8i.2xlarge`, 8 vCPUs),
pinned to logical CPU 7. Each timing is the median of three runs per revision
and flag setting. Before is `3032570`; after is `a6433b9` (`src/` tree
`f67efb9cfcad`). The VM ran Debian
13, Linux `6.12.118+deb13-cloud-amd64`, and `rustc 1.102.0-nightly (137d1d494)`.
Both revisions used the same dependency lockfile, default backends with
`--features nightly`, and bundled libsodium 1.0.22 (`libsodium-sys-stable`
1.24.6). The binaries were built before timing and run in alternating order.
Each libsodium column comes from the corresponding *after* binary.

**`RUSTFLAGS=-Ctarget-cpu=native`**, ns/op:

| Operation | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: |
| X25519 public-key derivation | 8,895.68 | 4,681.20 | 1.90× | 10,709.01 | 2.29× |
| X25519 shared-secret computation | 26,701.58 | 20,387.67 | 1.31× | 31,374.13 | 1.54× |
| Secretstream push, 64 B | 216.61 | 187.08 | 1.16× | 368.77 | 1.97× |
| Secretstream push, 16 KiB | 3,908.61 | 3,907.27 | 1.00× | 6,585.33 | 1.69× |
| X-Wing key generation | 18,679.43 | 14,196.82 | 1.32× | 38,236.38 | 2.69× |
| X-Wing encapsulation | 42,940.06 | 33,119.05 | 1.30× | 74,474.03 | 2.25× |
| X-Wing decapsulation | 49,257.27 | 39,441.54 | 1.25× | 107,284.59 | 2.72× |

**`RUSTFLAGS` unset** (runtime dispatch), ns/op:

| Operation | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: |
| X25519 public-key derivation | 8,730.30 | 4,966.17 | 1.76× | 10,710.38 | 2.16× |
| X25519 shared-secret computation | 25,327.45 | 20,516.30 | 1.23× | 31,337.39 | 1.53× |
| Secretstream push, 64 B | 216.61 | 181.97 | 1.19× | 368.34 | 2.02× |
| Secretstream push, 16 KiB | 3,902.62 | 3,913.09 | 1.00× | 6,477.35 | 1.66× |
| X-Wing key generation | 21,197.82 | 16,668.49 | 1.27× | 38,181.76 | 2.29× |
| X-Wing encapsulation | 45,455.55 | 35,876.10 | 1.27× | 74,577.65 | 2.08× |
| X-Wing decapsulation | 53,910.17 | 43,403.76 | 1.24× | 107,514.80 | 2.48× |

To reproduce, run the [X25519 and secretstream benchmark command](#x25519-and-secretstream-on-arm)
below, adding `'classic::crypto_kem_xwing::benches::'` as a third filter.

## X25519 and secretstream on Arm

These Neoverse V3 timings are from `d653d98`, before the change to how the
X25519 ladder stores and wipes its output. X25519 public-key derivation multiplies
by the fixed base point; shared-secret computation multiplies by a peer’s public
key. Both use the [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1)
inputs and check the expected output before timing.

Secretstream push encrypts one `TAG_MESSAGE` record with no associated data. Both
implementations start from the same key and header, check the first ciphertext and
advanced stream state against each other, then push successive records into a reused
output buffer. Header generation, stream initialization, and allocation are not timed.

| Operation | dryoc, native | libsodium, native | Speedup | dryoc, no flags | libsodium, no flags | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| X25519 public-key derivation | 5,963.88 ns | 10,397.38 ns | 1.74× | 6,029.94 ns | 10,399.45 ns | 1.72× |
| X25519 shared-secret computation | 18,250.91 ns | 33,541.64 ns | 1.84× | 18,256.77 ns | 33,576.53 ns | 1.84× |
| Secretstream push, 64 B | 182.44 ns | 382.02 ns | 2.09× | 183.46 ns | 384.07 ns | 2.09× |
| Secretstream push, 16 KiB | 4,930.70 ns | 29,749.91 ns | 6.03× | 5,055.01 ns | 29,814.58 ns | 5.90× |

Speedup is libsodium latency divided by dryoc latency. Each column uses the median
of three runs on core 7 with the default backends (`--features nightly`); only the
native build sets `RUSTFLAGS=-Ctarget-cpu=native`. All run-to-run spreads were
below 0.5%. To run these pairs alone:

```sh
taskset -c 7 cargo +nightly bench --lib --features nightly -- \
    'classic::crypto_core::benches::' \
    'classic::crypto_secretstream_xchacha20poly1305::tests::native_tests::benches::'
```

## Short ChaCha20 messages on NEON

AArch64 CPUs without SVE2, such as Apple silicon, use the NEON ChaCha20 kernel,
whose full chunk is nine blocks. Runs of two blocks now use two interleaved scalar
blocks, and runs of three or four use a single four-block lane set. That covers
short ChaCha20-Poly1305 and secretstream messages, plus the short tail of longer
ones.

These are Apple M3 Max timings: medians of three alternating runs per revision,
`RUSTFLAGS` unset, without CPU affinity. Before is `769cbf2`; after is `70657e6`
(`src/` tree `d963d473a398`). macOS 27.3.1, `rustc 1.102.0-nightly (5989b83b1)`,
bundled libsodium 1.0.23 (`libsodium-sys-stable` 1.25.0). Spreads were at most 1.1%
for dryoc and 2.4% for libsodium.

| Operation | Before | After | Before / after | libsodium | libsodium / after |
| --- | ---: | ---: | ---: | ---: | ---: |
| ChaCha20-Poly1305 encrypt, 64 B | 234.92 ns | 160.86 ns | 1.46× | 208.08 ns | 1.29× |
| ChaCha20-Poly1305 encrypt, 256 B | 337.34 ns | 299.16 ns | 1.13× | 477.59 ns | 1.60× |
| Secretstream push, 64 B | 330.98 ns | 218.55 ns | 1.51× | 309.68 ns | 1.42× |
| Secretstream push, 16 KiB | 7,675.81 ns | 7,592.24 ns | 1.01× | 23,749.01 ns | 3.13× |

```sh
cargo +nightly bench --lib --features nightly -- \
    crypto_aead_chacha20poly1305_ietf::benches \
    crypto_secretstream_xchacha20poly1305
```

## Without `target-cpu=native`

Same `cargo +nightly bench --features nightly` run with no `RUSTFLAGS` — what
a crates.io consumer gets. Runtime-detected kernels don't need flags
(per-function `target_feature`), so on the Xeon that still covers Poly1305,
secretbox, Argon2id and KEM; on the Neoverse V3 secretbox, Argon2id and KEM.

### Intel Xeon 6975P-C

| Workload | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| --- | ---: | ---: | ---: | ---: | ---: |
| Poly1305, 64 B | `31.78 ns/iter` | `2,014 MB/s` | `44.70 ns/iter` | `1,432 MB/s` | `1.41x faster` |
| Poly1305, 1 KiB | `116.81 ns/iter` | `8,766 MB/s` | `267.89 ns/iter` | `3,822 MB/s` | `2.29x faster` |
| Poly1305, 16 KiB | `930.06 ns/iter` | `17,616 MB/s` | `3,740.71 ns/iter` | `4,380 MB/s` | `4.02x faster` |
| Poly1305, 1 MiB | `56,200.27 ns/iter` | `18,658 MB/s` | `235,266.88 ns/iter` | `4,457 MB/s` | `4.19x faster` |
| Secretbox, 64 B | `256.92 ns/iter` | `249 MB/s` | `357.57 ns/iter` | `179 MB/s` | `1.39x faster` |
| Secretbox, 1 KiB | `392.11 ns/iter` | `2,612 MB/s` | `1,246.97 ns/iter` | `821 MB/s` | `3.18x faster` |
| Secretbox, 16 KiB | `3,775.91 ns/iter` | `4,339 MB/s` | `10,429.47 ns/iter` | `1,571 MB/s` | `2.76x faster` |
| Secretbox, 1 MiB | `231,843.10 ns/iter` | `4,523 MB/s` | `626,616.80 ns/iter` | `1,673 MB/s` | `2.70x faster` |
| Argon2id, 64 KiB | `32,418.98 ns/iter` | `4,043 MB/s` | `36,021.00 ns/iter` | `3,639 MB/s` | `1.11x faster` |
| Argon2id, 1 MiB | `374,195.30 ns/iter` | `5,604 MB/s` | `360,096.50 ns/iter` | `5,824 MB/s` | `1.04x slower` |
| BLAKE2b, 694,200 B (default) | `514,435.00 ns/iter` | – | `611,076.90 ns/iter` | – | `1.19x faster` |
| BLAKE2b, 694,200 B (portable SIMD) | `754,223.40 ns/iter` | – | `611,076.90 ns/iter` | – | `1.23x slower` |
| ML-KEM-768 key generation | `12,611.70 ns/iter` | – | `26,212.36 ns/iter` | – | `2.08x faster` |
| ML-KEM-768 encapsulation | `12,986.30 ns/iter` | – | `30,715.30 ns/iter` | – | `2.36x faster` |
| ML-KEM-768 decapsulation | `14,538.37 ns/iter` | – | `36,656.90 ns/iter` | – | `2.52x faster` |
| X-Wing key generation | `22,784.53 ns/iter` | – | `40,279.42 ns/iter` | – | `1.77x faster` |
| X-Wing encapsulation | `47,242.61 ns/iter` | – | `77,383.90 ns/iter` | – | `1.64x faster` |
| X-Wing decapsulation | `55,340.72 ns/iter` | – | `110,562.79 ns/iter` | – | `2.00x faster` |

What moves without the flag is the generic-target surrounding code: Poly1305 /
secretbox at 1 KiB lose 3–5%, Argon2id drops from `1.23x` to `1.11x` at 64 KiB
and flips at 1 MiB (367–376 µs vs libsodium's 358–363 µs), and portable-SIMD
BLAKE2b falls back to SSE2 width. The KEM rows are faster without the flag
(ML-KEM decapsulation 14,538 vs 16,994 ns, not profiled); libsodium is within
noise either way.

### Arm Neoverse V3

| Workload | dryoc time | dryoc throughput | libsodium time | libsodium throughput | Relative |
| --- | ---: | ---: | ---: | ---: | ---: |
| Poly1305, 64 B | `23.02 ns/iter` | `2,780 MB/s` | `40.55 ns/iter` | `1,578 MB/s` | `1.76x faster` |
| Poly1305, 1 KiB | `209.64 ns/iter` | `4,885 MB/s` | `527.55 ns/iter` | `1,941 MB/s` | `2.52x faster` |
| Poly1305, 16 KiB | `2,358.08 ns/iter` | `6,948 MB/s` | `8,339.31 ns/iter` | `1,965 MB/s` | `3.54x faster` |
| Poly1305, 1 MiB | `146,442.30 ns/iter` | `7,160 MB/s` | `533,428.10 ns/iter` | `1,966 MB/s` | `3.64x faster` |
| Secretbox, 64 B | `173.99 ns/iter` | `368 MB/s` | `228.75 ns/iter` | `280 MB/s` | `1.31x faster` |
| Secretbox, 1 KiB | `622.91 ns/iter` | `1,644 MB/s` | `1,653.89 ns/iter` | `619 MB/s` | `2.66x faster` |
| Secretbox, 16 KiB | `6,824.48 ns/iter` | `2,401 MB/s` | `24,476.21 ns/iter` | `669 MB/s` | `3.59x faster` |
| Secretbox, 1 MiB | `405,066.15 ns/iter` | `2,589 MB/s` | `1,563,045.30 ns/iter` | `671 MB/s` | `3.86x faster` |
| Argon2id, 64 KiB | `33,120.07 ns/iter` | `3,957 MB/s` | `92,016.66 ns/iter` | `1,424 MB/s` | `2.78x faster` |
| Argon2id, 1 MiB | `415,569.30 ns/iter` | `5,046 MB/s` | `1,255,196.60 ns/iter` | `1,671 MB/s` | `3.02x faster` |
| BLAKE2b, 694,200 B (default) | `416,716.60 ns/iter` | – | `597,667.80 ns/iter` | – | `1.43x faster` |
| BLAKE2b, 694,200 B (portable SIMD) | `1,402,285.20 ns/iter` | – | `597,998.90 ns/iter` | – | `2.34x slower` |
| ML-KEM-768 key generation | `5,856.65 ns/iter` | – | `17,519.61 ns/iter` | – | `2.99x faster` |
| ML-KEM-768 encapsulation | `5,933.88 ns/iter` | – | `20,375.56 ns/iter` | – | `3.43x faster` |
| ML-KEM-768 decapsulation | `6,934.91 ns/iter` | – | `24,317.14 ns/iter` | – | `3.51x faster` |
| X-Wing key generation | `12,935.49 ns/iter` | – | `28,576.60 ns/iter` | – | `2.21x faster` |
| X-Wing encapsulation | `30,574.81 ns/iter` | – | `64,916.44 ns/iter` | – | `2.12x faster` |
| X-Wing decapsulation | `35,245.07 ns/iter` | – | `86,730.07 ns/iter` | – | `2.46x faster` |

Without native flags, the largest change among the default dryoc timings was
3.5% for 1 MiB secretbox (`405,066.15 ns/iter` without the flag,
`391,218.10 ns/iter` with it). The CPU still selects the same kernels.
Portable-SIMD BLAKE2b took 1.77× as long without native flags.

## Benchmark Coverage

Which implementation each build uses on each machine:

| Algorithm | Xeon: software / default build | Xeon: `simd_backend,nightly` build | Neoverse V3: software / default build | Neoverse V3: `simd_backend,nightly` build | libsodium baseline |
| --- | --- | --- | --- | --- | --- |
| Poly1305 | `poly1305_soft` + runtime `poly1305_x86_64` (AVX2 / AVX-512F / AVX-512 IFMA) | same; `poly1305_simd` compiled for tests only | `poly1305_soft` + `poly1305_aarch64` `asm!` block loops | same; `poly1305_simd` compiled for tests only | `libsodium_poly1305_*_bench` |
| XSalsa20-Poly1305 secretbox | `salsa20_x86_64` (AVX2 / AVX-512) + Poly1305 above | same; `salsa20_simd` compiled for tests only | `salsa20_neon` (NEON / NEON+`sha3` / SVE2) + Poly1305 above | same; `salsa20_simd` compiled for tests only | `libsodium_secretbox_detached_*_bench` |
| Argon2id password hashing | runtime `argon2_x86_64` (AVX2 / AVX-512F), else `argon2_soft` | runtime `argon2_x86_64`, else `argon2_simd` | runtime `argon2_neon` (SVE2), else `argon2_soft` | runtime `argon2_neon`, else `argon2_simd` | `libsodium_argon2id_*_bench` |
| BLAKE2b | `blake2b_soft` + runtime `blake2b_x86_64` (AVX2 / AVX-512VL) | `blake2b_simd` | `blake2b_soft` + `blake2b_aarch64` rounds | `blake2b_simd` | `libsodium_blake2b_bench` |
| ML-KEM-768 and X-Wing | `mlkem_soft` + runtime `mlkem_x86_64` (AVX2), 4-way AVX2 Keccak | same kernels, yet 12–44% faster in this run (see above) | `mlkem_soft` + runtime `mlkem_neon`, 3-way (`keccak3_aarch64`) or 2-way SHA3-extension Keccak, integer/NEON X25519 ladder | same | `libsodium_mlkem768_*_bench`, `libsodium_xwing_*_bench` |

Add a section when a second implementation lands or performance work starts on
an uncovered algorithm.
