//! Lane-wise field arithmetic shared by the AVX-512IFMA Curve25519 kernels.
//! These macros expand inside the feature-checked kernels so no secret vector
//! state crosses an out-of-line call, including in size-optimized builds.

macro_rules! limbs {
    ($i:ident => $e:expr) => {{
        macro_rules! limb {
            ($n: literal) => {{
                let $i = $n;
                $e
            }};
        }
        [limb!(0), limb!(1), limb!(2), limb!(3), limb!(4)]
    }};
}

macro_rules! perm {
    ($v:expr; $a:literal, $b:literal, $c:literal, $d:literal) => {
        _mm512_permutex_epi64::<{ $a | ($b << 2) | ($c << 4) | ($d << 6) }>($v)
    };
}

macro_rules! times19 {
    ($v:expr) => {{
        let v = $v;
        _mm512_add_epi64(
            _mm512_add_epi64(_mm512_slli_epi64::<4>(v), _mm512_slli_epi64::<1>(v)),
            v,
        )
    }};
}

// Parallel carry pass: each limb (masked to 51 bits) receives the carry
// from its previous limb (times 19 for the wrap from limb 4 to limb 0).
macro_rules! carry {
    ($v:expr) => {{
        let [a, b, c, d, e] = $v;
        let m = _mm512_set1_epi64(MASK51 as i64);
        [
            _mm512_add_epi64(_mm512_and_si512(a, m), times19!(_mm512_srli_epi64::<51>(e))),
            _mm512_add_epi64(_mm512_and_si512(b, m), _mm512_srli_epi64::<51>(a)),
            _mm512_add_epi64(_mm512_and_si512(c, m), _mm512_srli_epi64::<51>(b)),
            _mm512_add_epi64(_mm512_and_si512(d, m), _mm512_srli_epi64::<51>(c)),
            _mm512_add_epi64(_mm512_and_si512(e, m), _mm512_srli_epi64::<51>(d)),
        ]
    }};
}

// Schoolbook columns without scaling any IFMA operand: the instruction
// would truncate a wrapped factor scaled by 19 to 52 bits. Accumulate the
// low and high 52-bit pieces into separate vectors for each raw column.
macro_rules! column {
    ($acc:expr; $($x:expr, $y:expr);+ $(;)?) => {{
        let mut lo = $acc;
        let mut hi = _mm512_setzero_si512();
        $(
            lo = _mm512_madd52lo_epu64(lo, $x, $y);
            hi = _mm512_madd52hi_epu64(hi, $x, $y);
        )+
        (lo, hi)
    }};
}

// Independent field multiply-adds. Every operand limb (including the addend)
// must be below 2^52. Move each high piece one limb up with weight 2 (52 bits
// to 51), then fold columns 5–9 into 0–4 with weight 19. Each folded column
// is below 20 * (2^52 + 5 * 3 * 2^52) < 2^61, so after the first carry the
// limbs are below 2^51 + 2^15, and after the second below 2^51 + 19.
macro_rules! mul_add {
    ($a:expr, $b:expr, $acc:expr) => {{
        let [a0, a1, a2, a3, a4] = $a;
        let [b0, b1, b2, b3, b4] = $b;
        let [c0, c1, c2, c3, c4] = $acc;
        let z = _mm512_setzero_si512();
        let (l0, h0) = column!(c0; a0, b0);
        let (l1, h1) = column!(c1; a0, b1; a1, b0);
        let (l2, h2) = column!(c2; a0, b2; a1, b1; a2, b0);
        let (l3, h3) = column!(c3; a0, b3; a1, b2; a2, b1; a3, b0);
        let (l4, h4) = column!(c4; a0, b4; a1, b3; a2, b2; a3, b1; a4, b0);
        let (l5, h5) = column!(z; a1, b4; a2, b3; a3, b2; a4, b1);
        let (l6, h6) = column!(z; a2, b4; a3, b3; a4, b2);
        let (l7, h7) = column!(z; a3, b4; a4, b3);
        let (l8, h8) = column!(z; a4, b4);
        let shift = _mm512_slli_epi64::<1>;
        let add = _mm512_add_epi64;
        carry!(carry!([
            add(l0, times19!(add(l5, shift(h4)))),
            add(add(l1, shift(h0)), times19!(add(l6, shift(h5)))),
            add(add(l2, shift(h1)), times19!(add(l7, shift(h6)))),
            add(add(l3, shift(h2)), times19!(add(l8, shift(h7)))),
            add(add(l4, shift(h3)), times19!(shift(h8))),
        ]))
    }};
}

/// Computes `L + R` or `L - R` lane-wise on weakly reduced operands, adding
/// `2p` in the subtracting lanes first. Both results are below 2^53 per
/// limb; one carry pass makes them valid IFMA inputs (below 2^52).
macro_rules! signed_sum {
    ($i:ident, $l:expr, $r:expr, $neg:literal) => {{
        let bias = _mm512_set1_epi64($crate::fe25519::TWO_P[$i] as i64);
        let r = $r;
        _mm512_add_epi64($l, _mm512_mask_sub_epi64(r, $neg, bias, r))
    }};
}

pub(crate) use carry;
pub(crate) use column;
pub(crate) use limbs;
pub(crate) use mul_add;
pub(crate) use perm;
pub(crate) use signed_sum;
pub(crate) use times19;

pub(crate) use super::MASK51;
