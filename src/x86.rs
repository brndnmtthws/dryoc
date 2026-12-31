//! CPU feature tokens for the kernels that also run on 32-bit x86: the SHA-256
//! and SHA-512 compressions. The single-state Keccak permutation shares
//! [`Bmi`] on x86-64. The tokens work like those in `x86_64.rs`, whose module
//! docs describe them.

/// Proof that the running CPU supports the SHA-256 instructions, with SSE4.1
/// and SSSE3 for the shuffles around them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sha(());

impl Sha {
    /// The token, if the CPU has `sha`, `sse4.1` and `ssse3`. rustc's
    /// `sse4.1` target feature implies `ssse3`, but detection reads one CPUID
    /// bit for each.
    #[inline]
    pub(crate) fn new() -> Option<Self> {
        (has_x86_feature!("sha") && has_x86_feature!("sse4.1") && has_x86_feature!("ssse3"))
            .then_some(Self(()))
    }
}

/// Proof that the running CPU supports BMI1 and BMI2, which give scalar code
/// `andn` and `rorx`, a rotation into another register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bmi(());

impl Bmi {
    /// The token, if the CPU has `bmi1` and `bmi2`.
    #[inline]
    pub(crate) fn new() -> Option<Self> {
        (has_x86_feature!("bmi1") && has_x86_feature!("bmi2")).then_some(Self(()))
    }
}
