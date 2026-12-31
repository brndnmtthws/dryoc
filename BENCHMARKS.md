# Benchmarks

These compare dryoc with libsodium 1.0.23 on one core of five CPUs, in default
builds with no special compiler flags. 2.0× means dryoc takes half as long as
libsodium.

![Speed of dryoc relative to libsodium](benchmarks/speedup.svg)

| | Xeon 6975P-C | EPYC 9R45 (Zen 5) | EPYC 7R13 (Zen 3) | Neoverse V3 | Apple M3 Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Poly1305, 16 KiB | 4.0× | 5.1× | 1.8× | 3.6× | 3.3× |
| Secretbox (XSalsa20-Poly1305), 16 KiB | 1.9× | 2.2× | 1.3× | 3.6× | 2.6× |
| Secretstream (XChaCha20-Poly1305), 16 KiB | 1.7× | 1.9× | 1.5× | 6.0× | 3.1× |
| BLAKE2b, 694 kB | 1.2× | 1.9× | 1.2× | 1.3× | 1.1× |
| SHA3-256, 16 KiB | 1.5× | 1.9× | 1.5× | 1.2× | 1.1× |
| Argon2id, 64 MiB, 2 passes | 1.1× | 1.1× | 1.0× | 2.5× | 1.1× |
| X25519 shared secret | 1.5× | 1.8× | 1.1× | 1.8× | 1.9× |
| Ed25519 sign | 1.8× | 2.2× | 1.4× | 1.7× | 1.6× |
| Ed25519 verify | 2.4× | 2.9× | 1.5× | 1.9× | 1.8× |
| ML-KEM-768 encapsulate | 6.0× | 7.2× | 5.0× | 2.7× | 2.1× |
| ML-KEM-768 decapsulate | 6.2× | 7.3× | 5.1× | 2.6× | 2.2× |
| X-Wing encapsulate | 2.4× | 3.0× | 2.0× | 2.0× | 2.0× |
| X-Wing decapsulate | 3.0× | 3.8× | 2.5× | 2.1× | 2.2× |

dryoc is faster in every row, though only just for Argon2id on Zen 3. Outside this
table, the two are about even for SipHash, and for SHA-256 on x86-64 CPUs with the
SHA extensions.

## Timings

The same operations in dryoc alone, plus ML-DSA, which libsodium does not have:

| | Xeon 6975P-C | EPYC 9R45 (Zen 5) | EPYC 7R13 (Zen 3) | Neoverse V3 | Apple M3 Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Poly1305, 16 KiB | 17.6 GB/s | 26.7 GB/s | 7.0 GB/s | 6.9 GB/s | 9.4 GB/s |
| Secretbox (XSalsa20-Poly1305), 16 KiB | 4.3 GB/s | 6.3 GB/s | 2.0 GB/s | 2.4 GB/s | 1.8 GB/s |
| Secretstream (XChaCha20-Poly1305), 16 KiB | 4.4 GB/s | 5.9 GB/s | 2.1 GB/s | 3.2 GB/s | 2.1 GB/s |
| BLAKE2b, 694 kB | 1.4 GB/s | 1.6 GB/s | 1.2 GB/s | 1.7 GB/s | 1.5 GB/s |
| SHA3-256, 16 KiB | 0.6 GB/s | 0.8 GB/s | 0.5 GB/s | 1.0 GB/s | 1.0 GB/s |
| Argon2id, 64 MiB, 2 passes | 24.5 ms | 21.8 ms | 36.4 ms | 41.6 ms | 42.8 ms |
| X25519 shared secret | 21.0 µs | 13.9 µs | 26.4 µs | 18.2 µs | 12.6 µs |
| Ed25519 sign | 5.8 µs | 4.0 µs | 9.5 µs | 6.6 µs | 5.0 µs |
| Ed25519 verify | 15.4 µs | 11.7 µs | 33.8 µs | 21.3 µs | 16.0 µs |
| ML-KEM-768 encapsulate | 5.0 µs | 3.9 µs | 7.5 µs | 5.6 µs | 5.5 µs |
| ML-KEM-768 decapsulate | 5.5 µs | 4.4 µs | 8.5 µs | 6.5 µs | 6.1 µs |
| X-Wing encapsulate | 30.0 µs | 20.3 µs | 41.1 µs | 30.2 µs | 21.9 µs |
| X-Wing decapsulate | 34.3 µs | 23.5 µs | 47.3 µs | 34.5 µs | 25.3 µs |
| ML-DSA-65 sign | 62.1 µs | 40.8 µs | 101 µs | 73.6 µs | 55.0 µs |
| ML-DSA-65 verify | 19.3 µs | 13.5 µs | 33.3 µs | 21.3 µs | 19.7 µs |

SLH-DSA-SHAKE-128s is [compared with OpenSSL](benchmarks/slh-dsa/README.md)
separately.

## Running them

This runs every benchmark, or those whose names contain an argument given after
`--`:

```sh
cargo +nightly bench --lib --features nightly
```

The results are medians of at least three runs, and vary with the CPU and
message size. On every CPU but the M3 Max, libsodium was built with both GCC
and clang, and each comparison uses the faster build. To redraw the chart, edit
`benchmarks/results.dat` and run `gnuplot -c benchmarks/charts.gp`.
