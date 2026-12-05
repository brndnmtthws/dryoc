//! # Stateless hash-based signatures (SLH-DSA)
//!
//! Use SLH-DSA to sign a message when your protocol requires it or when you
//! want a hash-based post-quantum alternative to lattice-based
//! [ML-DSA](crate::sign). The trade-off is larger signatures and slower
//! signing. A signature lets others verify a message, but does not hide it.
//! Keep the signing key secret, and give verifiers a trusted way to obtain
//! the public key.
//!
//! See [`shake_128s`] for the FIPS 205 SLH-DSA-SHAKE-128s API and an example.
//! It signs the message itself (not a prehash) and writes a 7,856-byte detached
//! signature into your buffer without allocating. Both sides must use the same
//! parameter set and context.

pub mod shake_128s;
