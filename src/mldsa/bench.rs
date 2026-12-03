//! Native ML-DSA latency. Run `cargo +nightly bench --features nightly
//! mldsa::bench`. Each reported iteration covers 16 cases so slow signing
//! attempts retain their weight. The internal API takes fixed randomness for
//! repeatability.

extern crate test;

use crate::test_prelude::*;

const CASES: usize = 16;
const CONTEXT: &[u8] = b"dryoc ML-DSA latency";

fn seed(i: usize) -> [u8; 32] {
    core::array::from_fn(|j| (i * 31 + j * 7) as u8)
}

fn random(i: usize) -> [u8; 32] {
    core::array::from_fn(|j| (i * 23 + j * 13 + 11) as u8)
}

fn messages() -> [u8; 1024] {
    core::array::from_fn(|j| (j * 19 + 3) as u8)
}

fn message(messages: &[u8; 1024], i: usize) -> &[u8] {
    let len = [0, 32, 128, 1024][i % 4];
    &messages[..len]
}

macro_rules! benches {
    ($name:ident, $params:ident) => {
        mod $name {
            use super::super::{PrivateKey, $params};
            use super::test::{Bencher, black_box};
            use super::*;

            #[bench]
            fn keygen(b: &mut Bencher) {
                let seeds = core::array::from_fn::<_, CASES, _>(seed);
                let mut pk = [0; $params::PK_LEN];
                let mut private = PrivateKey::zero();
                b.iter(|| {
                    for seed in &seeds {
                        $params::keygen(black_box(seed), &mut pk, &mut private);
                        black_box((&pk, &private));
                    }
                });
            }

            #[bench]
            fn sign(b: &mut Bencher) {
                let messages = messages();
                let mut cases = Vec::with_capacity(CASES);
                let mut pk = [0; $params::PK_LEN];
                for i in 0..CASES {
                    let mut private = PrivateKey::zero();
                    $params::keygen(&seed(i), &mut pk, &mut private);
                    cases.push((private, message(&messages, i), random(i)));
                }
                let mut signature = [0; $params::SIG_LEN];
                b.iter(|| {
                    for (private, msg, random) in &cases {
                        $params::sign(
                            black_box(private),
                            black_box(msg),
                            CONTEXT,
                            black_box(random),
                            &mut signature,
                        )
                        .expect("sign");
                        black_box(&signature);
                    }
                });
            }

            #[bench]
            fn verify(b: &mut Bencher) {
                let messages = messages();
                let mut cases = Vec::with_capacity(CASES);
                let mut private = PrivateKey::zero();
                for i in 0..CASES {
                    let (mut pk, mut signature) = ([0; $params::PK_LEN], [0; $params::SIG_LEN]);
                    let msg = message(&messages, i);
                    $params::keygen(&seed(i), &mut pk, &mut private);
                    $params::sign(&private, msg, CONTEXT, &random(i), &mut signature)
                        .expect("sign");
                    cases.push((pk, msg, signature));
                }
                b.iter(|| {
                    for (pk, msg, signature) in &cases {
                        assert!($params::verify(
                            black_box(pk),
                            black_box(msg),
                            CONTEXT,
                            black_box(signature),
                        ));
                    }
                });
            }
        }
    };
}

benches!(mldsa65, MlDsa65);
benches!(mldsa87, MlDsa87);
