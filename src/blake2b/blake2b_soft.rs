//! Portable BLAKE2b compression, and the selection of the `asm!` kernels.

use super::BLOCKBYTES;

/// One BLAKE2b `G` mixing step on four state words with two message words.
#[cfg(any(
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    miri,
    test
))]
macro_rules! g {
    ($v:ident, $a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
        $v[$a] = $v[$a].wrapping_add($v[$b]).wrapping_add($x);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(32);
        $v[$c] = $v[$c].wrapping_add($v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(24);
        $v[$a] = $v[$a].wrapping_add($v[$b]).wrapping_add($y);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(16);
        $v[$c] = $v[$c].wrapping_add($v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(63);
    };
}

/// One full BLAKE2b round; `$s*` are the SIGMA permutation entries for the
/// round, spelled out as literals so every index is a compile-time constant.
#[cfg(any(
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    miri,
    test
))]
macro_rules! round {
    (
        $v:ident,
        $m:ident,
        $s0:literal,
        $s1:literal,
        $s2:literal,
        $s3:literal,
        $s4:literal,
        $s5:literal,
        $s6:literal,
        $s7:literal,
        $s8:literal,
        $s9:literal,
        $s10:literal,
        $s11:literal,
        $s12:literal,
        $s13:literal,
        $s14:literal,
        $s15:literal
    ) => {
        g!($v, 0, 4, 8, 12, $m[$s0], $m[$s1]);
        g!($v, 1, 5, 9, 13, $m[$s2], $m[$s3]);
        g!($v, 2, 6, 10, 14, $m[$s4], $m[$s5]);
        g!($v, 3, 7, 11, 15, $m[$s6], $m[$s7]);
        g!($v, 0, 5, 10, 15, $m[$s8], $m[$s9]);
        g!($v, 1, 6, 11, 12, $m[$s10], $m[$s11]);
        g!($v, 2, 7, 8, 13, $m[$s12], $m[$s13]);
        g!($v, 3, 4, 9, 14, $m[$s14], $m[$s15]);
    };
}

/// The twelve BLAKE2b rounds over the working state `v` with the message
/// words of `block`.
///
/// `#[inline(always)]`, as are the rounds it selects: out of line (at
/// opt-level `z`, once there is a second caller) they would take the working
/// state `v` through memory.
#[cfg(any(not(target_arch = "x86_64"), miri, test))]
#[inline(always)]
fn rounds(v: &mut [u64; 16], block: &[u8; BLOCKBYTES]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    super::blake2b_aarch64::rounds(v, block);
    #[cfg(any(not(all(target_arch = "aarch64", target_endian = "little")), miri))]
    rounds_portable(v, block);
}

#[cfg(any(
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )),
    miri,
    test
))]
#[inline(always)]
fn rounds_portable(v: &mut [u64; 16], block: &[u8; BLOCKBYTES]) {
    // Spelled out: the `zip` loop this replaces stayed out of line at
    // opt-level `z` and `s`, taking the message words (the key, in a keyed
    // hash's first block) through a memory array.
    let (
        [
            c0,
            c1,
            c2,
            c3,
            c4,
            c5,
            c6,
            c7,
            c8,
            c9,
            c10,
            c11,
            c12,
            c13,
            c14,
            c15,
        ],
        [],
    ) = block.as_chunks::<8>()
    else {
        unreachable!("a block is sixteen words")
    };
    let m = [
        u64::from_le_bytes(*c0),
        u64::from_le_bytes(*c1),
        u64::from_le_bytes(*c2),
        u64::from_le_bytes(*c3),
        u64::from_le_bytes(*c4),
        u64::from_le_bytes(*c5),
        u64::from_le_bytes(*c6),
        u64::from_le_bytes(*c7),
        u64::from_le_bytes(*c8),
        u64::from_le_bytes(*c9),
        u64::from_le_bytes(*c10),
        u64::from_le_bytes(*c11),
        u64::from_le_bytes(*c12),
        u64::from_le_bytes(*c13),
        u64::from_le_bytes(*c14),
        u64::from_le_bytes(*c15),
    ];
    round!(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(v, m, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
    round!(v, m, 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4);
    round!(v, m, 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8);
    round!(v, m, 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13);
    round!(v, m, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9);
    round!(v, m, 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11);
    round!(v, m, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10);
    round!(v, m, 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5);
    round!(v, m, 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0);
    round!(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(v, m, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
}

/// Compresses `block` into `sh`, on x86-64 with the kernel for the running CPU.
///
/// Out of line at opt-level `z` (on x86-64 at every level), which adds no
/// copy: it only gets `&mut` to the chaining value it updates (the state's
/// own, or `hash_whole`'s wiped one) and `&` to the block.
#[inline]
pub(super) fn compress(sh: &mut [u64; 8], st: &[u64; 2], sf: &[u64; 2], block: &[u8; BLOCKBYTES]) {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    super::blake2b_x86_64::detect().compress(sh, *st, *sf, block);
    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    compress_portable(sh, st, sf, block);
}

/// One BLAKE2b compression without the x86-64 kernels.
///
/// The working state `v` and the message words only flow through inlined
/// rounds with constant indices, so they live in registers and compiler
/// spill slots, which are out of Rust's reach and are not wiped.
#[cfg(any(not(target_arch = "x86_64"), miri, test))]
#[inline]
fn compress_portable(sh: &mut [u64; 8], st: &[u64; 2], sf: &[u64; 2], block: &[u8; BLOCKBYTES]) {
    use super::IV;

    let mut v = [
        sh[0],
        sh[1],
        sh[2],
        sh[3],
        sh[4],
        sh[5],
        sh[6],
        sh[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        st[0] ^ IV[4],
        st[1] ^ IV[5],
        sf[0] ^ IV[6],
        sf[1] ^ IV[7],
    ];

    rounds(&mut v, block);

    // Spelled out: at opt-level `z` a loop over `i` kept `v` in a stack
    // array.
    sh[0] ^= v[0] ^ v[8];
    sh[1] ^= v[1] ^ v[9];
    sh[2] ^= v[2] ^ v[10];
    sh[3] ^= v[3] ^ v[11];
    sh[4] ^= v[4] ^ v[12];
    sh[5] ^= v[5] ^ v[13];
    sh[6] ^= v[6] ^ v[14];
    sh[7] ^= v[7] ^ v[15];
}

#[cfg(all(
    test,
    not(miri),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )
))]
mod tests {
    use super::*;
    use crate::utils::test_util::XorShift64;

    /// The register-scheduled AArch64 rounds agree with the portable rounds
    /// on random states and blocks.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_rounds_match_portable() {
        let mut rng = XorShift64::new(0x243f_6a88_85a3_08d3);
        for _ in 0..200 {
            let mut v = [0u64; 16];
            for word in &mut v {
                *word = rng.next_u64();
            }
            let mut block = [0u8; BLOCKBYTES];
            for chunk in block.as_chunks_mut::<8>().0 {
                *chunk = rng.next_u64().to_le_bytes();
            }
            let mut expected = v;
            rounds_portable(&mut expected, &block);
            rounds(&mut v, &block);
            assert_eq!(v, expected);
        }
    }

    /// Every supported x86-64 kernel agrees with the portable compression
    /// on random chaining states, counters, flags and blocks.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_x86_64_compress_matches_portable() {
        let mut rng = XorShift64::new(0x1319_8a2e_0370_7344);
        for kernel in super::super::blake2b_x86_64::Kernel::all() {
            for _ in 0..200 {
                let h: [u64; 8] = core::array::from_fn(|_| rng.next_u64());
                let t = [rng.next_u64(), rng.next_u64()];
                let f = [rng.next_u64(), rng.next_u64()];
                let mut block = [0u8; BLOCKBYTES];
                for chunk in block.as_chunks_mut::<8>().0 {
                    *chunk = rng.next_u64().to_le_bytes();
                }
                let mut expected = h;
                compress_portable(&mut expected, &t, &f, &block);
                let mut actual = h;
                kernel.compress(&mut actual, t, f, &block);
                assert_eq!(actual, expected, "{kernel:?}");
            }
        }
    }
}
