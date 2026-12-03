//! # Stateless hash-based signatures (SLH-DSA)
//!
//! Use SLH-DSA when your protocol calls for it or you need a hash-based
//! alternative to lattice-based [ML-DSA](crate::sign). The
//! [`shake_128s`] module implements the FIPS 205 SLH-DSA-SHAKE-128s
//! parameter set without heap allocation. Its signatures are 7,856 bytes,
//! and signing is slower than with ML-DSA or Ed25519.
//!
//! Signatures do not encrypt the message. A valid signature proves only
//! control of the matching secret key, not who owns that key: verifiers must
//! obtain the signer's public key through a trusted channel.

pub mod shake_128s;
