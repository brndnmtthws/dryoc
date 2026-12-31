//! The CPU feature token of the kernel that also runs on 32-bit x86, the
//! SHA-256 compression. It works like those in `x86_64.rs`, whose module docs
//! describe them.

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
