//! What the kernels for vectors of eight coefficients (`mlkem_neon.rs` and
//! `mlkem_wasm32.rs`) have in common: the twiddles of the layers whose
//! butterflies span less than a vector, laid out by lane, and a polynomial's
//! coefficients as rows of a vector each.

use super::Poly;
use super::mlkem_soft::{QINV, ZETAS};

/// Per-lane twiddle factors with their Montgomery multipliers `zeta * q^-1
/// mod 2^16`, so a product by a twiddle needs no low multiply by `q^-1`.
#[derive(Clone, Copy)]
pub(super) struct Twiddle {
    pub(super) zeta: [i16; 8],
    pub(super) zeta_qinv: [i16; 8],
}

/// Sixteen per-lane twiddle vectors, one per pair of coefficient vectors
/// `p`: lane `l` holds `ZETAS[base + i]` (or `ZETAS[base - i]` when
/// `descending`) for `i = step * p + l / (8 / step)`, i.e. `step` twiddles
/// per pair, each repeated over `8 / step` lanes; with `alternate`, odd
/// lanes are negated.
const fn twiddles(base: usize, step: usize, descending: bool, alternate: bool) -> [Twiddle; 16] {
    let mut table = [Twiddle {
        zeta: [0; 8],
        zeta_qinv: [0; 8],
    }; 16];
    let mut p = 0;
    while p < 16 {
        let mut l = 0;
        while l < 8 {
            let i = step * p + l / (8 / step);
            let zeta = ZETAS[if descending { base - i } else { base + i }];
            let zeta = if alternate && l % 2 == 1 { -zeta } else { zeta };
            table[p].zeta[l] = zeta;
            table[p].zeta_qinv[l] = zeta.wrapping_mul(QINV);
            l += 1;
        }
        p += 1;
    }
    table
}

/// Forward layer `len = 4` on the pair regrouped as `[0..4, 8..12]` and
/// `[4..8, 12..16]`: blocks `2p` and `2p + 1`.
pub(super) static NTT_LEN4: [Twiddle; 16] = twiddles(32, 2, false, false);
/// Forward layer `len = 2` on the pair regrouped as 32-bit lanes `[0, 4, 8,
/// 12]` and `[2, 6, 10, 14]`: blocks `4p .. 4p + 4`.
pub(super) static NTT_LEN2: [Twiddle; 16] = twiddles(64, 4, false, false);
/// Inverse layer `len = 2`, same grouping as [`NTT_LEN2`], twiddles from the
/// top of the table down.
pub(super) static INVNTT_LEN2: [Twiddle; 16] = twiddles(127, 4, true, false);
/// Inverse layer `len = 4`, same grouping as [`NTT_LEN4`].
pub(super) static INVNTT_LEN4: [Twiddle; 16] = twiddles(63, 2, true, false);
/// Base multiplication on the even/odd coefficients of sixteen: lane `m` is
/// the degree-one residue `m`, of group `4p + m / 2`, whose modulus is
/// `X^2 - zeta` for even `m` and `X^2 + zeta` for odd `m`.
pub(super) static BASEMUL: [Twiddle; 16] = twiddles(64, 4, false, true);

/// The polynomial as 32 rows of eight coefficients.
#[inline(always)]
pub(super) fn rows(r: &mut Poly) -> &mut [[i16; 8]; 32] {
    r.as_chunks_mut::<8>().0.try_into().unwrap()
}

/// The polynomial as sixteen pairs of rows of eight coefficients.
#[inline(always)]
pub(super) fn pairs(r: &Poly) -> &[[[i16; 8]; 2]; 16] {
    r.as_chunks::<8>().0.as_chunks::<2>().0.try_into().unwrap()
}
