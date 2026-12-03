//! # Stateless hash-based signatures (SLH-DSA)
//!
//! SLH-DSA is a post-quantum signature scheme standardized in NIST FIPS 205.
//! Unlike [`Ed25519`](crate::sign), it uses hash functions instead of elliptic
//! curves, with larger signatures and slower signing.
//!
//! Signatures do not encrypt the message. Verifiers must obtain the signer's
//! public key through a trusted channel.
//!
//! [`shake_128s`] provides SLH-DSA-SHAKE-128s without heap allocation.

pub mod shake_128s;
