//! AVX2 and AVX-512 ML-DSA polynomial arithmetic.
//!
//! Both instruction sets run the same code, instantiated by `kernels!` for
//! vectors of eight and sixteen 32-bit coefficients. The Montgomery products
//! take the even and the odd lanes in turn, `hi(x * z) - hi(lo(x * z * q^-1)
//! * q)` with `z * q^-1` precomputed for the twiddle factors, and lie in
//! `(-q, q)` for every 32-bit `x`.
//!
//! The transforms reduce lazily. A forward butterfly adds a product to a
//! coefficient, so eight layers leave canonical inputs within `9 q`, and one
//! reduction at the end suffices. An inverse butterfly replaces a pair by
//! its sum and a product: sums at most double in every layer, and from
//! canonical inputs stay within `256 (q - 1) < 2^31`, so the inverse
//! transform needs no reduction before its final scaling, which is merged
//! into the last layer.
//!
//! A pointwise product of canonical coefficients is below `q^2 / 2^32 + q /
//! 2 < 0.502 q`, so `product` leaves it as it is: the sums then stay within
//! `256 * 0.502 q`, and the final products, whose factors are canonical,
//! within `(256 * 0.502 q) q / 2^32 + q / 2 < 0.76 q`.
//!
//! The layers whose butterflies span whole vectors run on whole vectors:
//! with AVX2 in two passes over memory, with AVX-512 on all sixteen vectors
//! in registers. For the shorter spans, the vectors of a pair exchange lanes
//! so that butterfly partners are in matching ones, with twiddle tables laid
//! out to match. The natural order is restored before the pair is stored,
//! and no layout leaks out of an operation. Control flow and memory access
//! are independent of the coefficients except in the matrix sampler, whose
//! input is public.
//!
//! Zeroization: the kernels work in place on the caller's polynomials, which
//! wipe themselves on drop. Loads and stores aside, the vector code is made
//! of macros, so the working values live in registers and in spill slots
//! the compiler adds. Rust cannot reliably wipe those, and wiping them would
//! force the values into memory, so the kernels add no wipes of their own.

use super::arith::{INVERSE_SCALE, N, Poly, Q, QINV, ZETAS, accept_candidates, matrix_candidates};
use crate::keccak::RATE_128;
use crate::x86_64::{Avx2, Avx512Vbmi2};

/// The kernels the running CPU has been verified to support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kernel {
    /// Eight coefficients per `ymm` register.
    Avx2(Avx2),
    /// Sixteen coefficients per `zmm` register. The kernels need less than
    /// the token's features, but the CPUs that have all of them are also
    /// those that run 512-bit multiplications without a lower clock.
    Avx512(Avx512Vbmi2),
}

/// The best kernels the running CPU supports.
#[inline]
pub(super) fn detect() -> Option<Kernel> {
    match Avx512Vbmi2::new() {
        Some(token) => Some(Kernel::Avx512(token)),
        None => Avx2::new().map(Kernel::Avx2),
    }
}

/// Calls the function of that name in `ymm` or `zmm`.
macro_rules! dispatch {
    ($self:ident, $name:ident($($arg:expr),*)) => {
        match $self {
            Kernel::Avx2(token) => ymm::$name(token, $($arg),*),
            Kernel::Avx512(token) => zmm::$name(token, $($arg),*),
        }
    };
}

impl Kernel {
    /// Every kernel the running CPU supports.
    #[cfg(test)]
    pub(super) fn all() -> impl Iterator<Item = Kernel> {
        let avx2 = Avx2::new().map(Kernel::Avx2);
        avx2.into_iter()
            .chain(Avx512Vbmi2::new().map(Kernel::Avx512))
    }

    /// `Arith::forward`.
    #[inline]
    pub(super) fn forward(self, poly: &mut Poly) {
        dispatch!(self, forward(poly));
    }

    /// `Arith::inverse_product`.
    #[inline]
    pub(super) fn inverse_product(self, poly: &mut Poly) {
        dispatch!(self, inverse_product(poly));
    }

    /// `Arith::row_product`.
    #[inline]
    pub(super) fn row_product<const L: usize>(
        self,
        out: &mut Poly,
        row: &[Poly; L],
        v: &[Poly; L],
        subtract: Option<(&Poly, &Poly)>,
    ) {
        dispatch!(self, row_product(out, row, v, subtract));
    }

    /// `Arith::product`.
    #[inline]
    pub(super) fn product(self, out: &mut Poly, a: &Poly, b: &Poly) {
        dispatch!(self, product(out, a, b));
    }

    /// `Arith::sample_matrix_block`.
    #[inline]
    pub(super) fn sample_matrix_block(self, out: &mut [i32], bytes: &[u8; RATE_128]) -> usize {
        dispatch!(self, sample_matrix_block(out, bytes))
    }

    /// `Arith::unpack20`.
    #[inline]
    pub(super) fn unpack20(self, poly: &mut Poly, bytes: &[u8; N * 20 / 8]) {
        dispatch!(self, unpack20(poly, bytes));
    }

    /// `f`, compiled for the kernels' instruction set where it is inlined,
    /// so that LLVM vectorizes its loops with it.
    #[inline]
    pub(super) fn vectorize<R>(self, f: impl FnOnce() -> R) -> R {
        dispatch!(self, vectorize(f))
    }
}

/// `x * q^-1 mod 2^32`, the low-product factor of a twiddle.
const fn with_qinv(x: i32) -> i32 {
    x.wrapping_mul(QINV)
}

/// `ZETAS` with [`with_qinv`] applied.
static ZETAS_QINV: [i32; N] = {
    let mut table = [0; N];
    let mut i = 0;
    while i < N {
        table[i] = with_qinv(ZETAS[i]);
        i += 1;
    }
    table
};

/// The twiddle of the inverse transform's last layer times
/// [`INVERSE_SCALE`], as a Montgomery factor.
const LAST_ROOT: i32 = {
    let product = ZETAS[1] as i64 * INVERSE_SCALE as i64;
    let low = with_qinv(product as i32);
    ((product - low as i64 * Q as i64) >> 32) as i32
};

/// The twiddles of one layer of butterfly span `len` below the vector
/// width `W`, one row per pair `m` of neighbouring vectors, each with its
/// [`with_qinv`] companion. The products take the factors from the even
/// lanes, so the twiddles of the odd lanes are in the even positions of a
/// second pair of arrays.
#[repr(align(64))]
struct Roots<const W: usize, const M: usize> {
    even: [[i32; W]; M],
    even_qinv: [[i32; W]; M],
    odd: [[i32; W]; M],
    odd_qinv: [[i32; W]; M],
}

impl<const W: usize, const M: usize> Roots<W, M> {
    /// `groups[lane]` is the butterfly group that lane belongs to within its
    /// vector pair. Group `g` of a layer uses `ZETAS[N / (2 * len) + g]` in
    /// the forward transform, and the inverse uses the same twiddles in
    /// descending order.
    const fn new(len: usize, groups: [usize; W], inverse: bool) -> Self {
        let mut roots = Self {
            even: [[0; W]; M],
            even_qinv: [[0; W]; M],
            odd: [[0; W]; M],
            odd_qinv: [[0; W]; M],
        };
        let layer = N / (2 * len);
        let mut m = 0;
        while m < M {
            let mut lane = 0;
            while lane < W {
                let group = m * (W / len) + groups[lane];
                let root = if inverse {
                    ZETAS[2 * layer - 1 - group]
                } else {
                    ZETAS[layer + group]
                };
                if lane % 2 == 0 {
                    roots.even[m][lane] = root;
                    roots.even_qinv[m][lane] = with_qinv(root);
                } else {
                    roots.odd[m][lane - 1] = root;
                    roots.odd_qinv[m][lane - 1] = with_qinv(root);
                }
                lane += 1;
            }
            m += 1;
        }
        roots
    }
}

/// Everything that does not depend on the vector width: expects the
/// aliases `add`, `sub`, `mul_even`, `odd_to_even`, `join`, `splat`,
/// `min_unsigned`, `zero` and `add_wide` for a vector type `V` of `W`
/// lanes, and the functions `load`, `store` and `opaque`, in scope.
macro_rules! kernels {
    ($token:ty, $features:literal) => {
        /// A multiplier for the even and for the odd lanes, each with its
        /// `* q^-1` companion.
        #[derive(Clone, Copy)]
        struct Root {
            even: V,
            even_qinv: V,
            odd: V,
            odd_qinv: V,
        }

        /// The multiplier `$root` with the companion `$qinv` in every lane.
        macro_rules! uniform {
            ($root: expr,$qinv: expr) => {{
                let (root, qinv) = (splat!($root), splat!($qinv));
                Root {
                    even: root,
                    even_qinv: qinv,
                    odd: root,
                    odd_qinv: qinv,
                }
            }};
        }

        /// `ZETAS[$k]` in every lane.
        macro_rules! zeta {
            ($k: expr) => {
                uniform!(ZETAS[$k], ZETAS_QINV[$k])
            };
        }

        /// Row `$m` of the `Roots` `$roots`.
        macro_rules! roots {
            ($roots: expr,$m: expr) => {{
                let (roots, m) = (&$roots, $m);
                Root {
                    even: load(&roots.even[m]),
                    even_qinv: load(&roots.even_qinv[m]),
                    odd: load(&roots.odd[m]),
                    odd_qinv: load(&roots.odd_qinv[m]),
                }
            }};
        }

        /// The product of the even lanes of `$a` and `$b`, of which only the
        /// low halves are used.
        macro_rules! mul_even_low {
            ($a: expr,$b: expr) => {
                opaque(mul_even!($a, $b))
            };
        }

        /// `hi(p) - hi(lo(p * q^-1) * q)` lane by lane, for the products
        /// `$even` and `$odd` of the even and the odd lanes and the low
        /// halves `$t_even` and `$t_odd` of their multiples of `q^-1`. The
        /// low halves of both terms are equal, so nothing is borrowed from
        /// the high ones.
        macro_rules! reduce_products {
            ($even: expr,$odd: expr,$t_even: expr,$t_odd: expr) => {{
                let q = splat!(Q);
                let even = sub!($even, mul_even!($t_even, q));
                let odd = sub!($odd, mul_even!($t_odd, q));
                join!(even, odd)
            }};
        }

        /// The Montgomery product of `$x` and the `Root` `$root`, in `(-q,
        /// q)`.
        macro_rules! mul_root {
            ($x: expr,$root: expr) => {{
                let (x, root): (V, Root) = ($x, $root);
                let x_odd = odd_to_even!(x);
                reduce_products!(
                    mul_even!(x, root.even),
                    mul_even!(x_odd, root.odd),
                    mul_even_low!(x, root.even_qinv),
                    mul_even_low!(x_odd, root.odd_qinv)
                )
            }};
        }

        /// Maps `(-q, q)` to `[0, q)`: of a number and the number plus `q`,
        /// the smaller as unsigned numbers.
        macro_rules! canonical {
            ($x: expr) => {{
                let x: V = $x;
                min_unsigned!(x, add!(x, splat!(Q)))
            }};
        }

        /// The forward butterfly `(a + b w, a - b w)`.
        macro_rules! ct {
            ($a: expr,$b: expr,$root: expr) => {{
                let t = mul_root!($b, $root);
                $b = sub!($a, t);
                $a = add!($a, t);
            }};
        }

        /// The inverse butterfly `(a + b, (b - a) w)`. The twiddles of the
        /// inverse transform are the negated forward ones, hence `b - a`.
        macro_rules! gs {
            ($a: expr,$b: expr,$root: expr) => {{
                let t = $a;
                $a = add!(t, $b);
                $b = mul_root!(sub!($b, t), $root);
            }};
        }

        /// The last inverse butterfly, with the final scaling. The results
        /// are canonical unless `$centered`.
        macro_rules! gs_last {
            ($centered: expr,$a: expr,$b: expr,$scale: expr,$root: expr) => {{
                let t = $a;
                $a = mul_root!(add!(t, $b), $scale);
                $b = mul_root!(sub!($b, t), $root);
                if !$centered {
                    $a = canonical!($a);
                    $b = canonical!($b);
                }
            }};
        }

        #[inline(always)]
        fn rows(poly: &Poly) -> &[[i32; W]] {
            poly.0.as_chunks().0
        }

        #[inline(always)]
        fn rows_mut(poly: &mut Poly) -> &mut [[i32; W]] {
            poly.0.as_chunks_mut().0
        }

        #[target_feature(enable = $features)]
        fn row_product_unchecked<const L: usize>(
            out: &mut Poly,
            row: &[Poly; L],
            v: &[Poly; L],
            subtract: Option<(&Poly, &Poly)>,
        ) {
            let qinv = splat!(QINV);
            for (i, out) in rows_mut(out).iter_mut().enumerate() {
                let (mut even, mut odd) = (zero!(), zero!());
                for (a, b) in row.iter().zip(v) {
                    let (a, b) = (load(&rows(a)[i]), load(&rows(b)[i]));
                    even = add_wide!(even, mul_even!(a, b));
                    odd = add_wide!(odd, mul_even!(odd_to_even!(a), odd_to_even!(b)));
                }
                if let Some((a, b)) = subtract {
                    let (a, b) = (load(&rows(a)[i]), load(&rows(b)[i]));
                    even = sub_wide!(even, mul_even!(a, b));
                    odd = sub_wide!(odd, mul_even!(odd_to_even!(a), odd_to_even!(b)));
                }
                let (t_even, t_odd) = (mul_even_low!(even, qinv), mul_even_low!(odd, qinv));
                store(out, canonical!(reduce_products!(even, odd, t_even, t_odd)));
            }
        }

        /// [`row_product_unchecked`], safe to call with the token for its
        /// target features.
        #[inline(always)]
        pub(super) fn row_product<const L: usize>(
            _: $token,
            out: &mut Poly,
            row: &[Poly; L],
            v: &[Poly; L],
            subtract: Option<(&Poly, &Poly)>,
        ) {
            // SAFETY: the token exists only after detection of the features
            // the kernel is compiled for.
            unsafe { row_product_unchecked(out, row, v, subtract) }
        }

        #[target_feature(enable = $features)]
        fn product_unchecked(out: &mut Poly, a: &Poly, b: &Poly) {
            let qinv = splat!(QINV);
            for ((out, a), b) in rows_mut(out).iter_mut().zip(rows(a)).zip(rows(b)) {
                let (a, b) = (load(a), load(b));
                let even = mul_even!(a, b);
                let odd = mul_even!(odd_to_even!(a), odd_to_even!(b));
                let (t_even, t_odd) = (mul_even_low!(even, qinv), mul_even_low!(odd, qinv));
                store(out, reduce_products!(even, odd, t_even, t_odd));
            }
            inverse_unchecked::<true>(out);
        }

        /// [`product_unchecked`], safe to call with the token for its target
        /// features.
        #[inline(always)]
        pub(super) fn product(_: $token, out: &mut Poly, a: &Poly, b: &Poly) {
            // SAFETY: the token exists only after detection of the features
            // the kernel is compiled for.
            unsafe { product_unchecked(out, a, b) }
        }

        #[target_feature(enable = $features)]
        fn vectorize_unchecked<R>(f: impl FnOnce() -> R) -> R {
            f()
        }

        /// [`vectorize_unchecked`], safe to call with the token for its
        /// target features.
        #[inline(always)]
        pub(super) fn vectorize<R>(_: $token, f: impl FnOnce() -> R) -> R {
            // SAFETY: the token exists only after detection of the features
            // the function is compiled for.
            unsafe { vectorize_unchecked(f) }
        }

        /// [`forward_unchecked`], safe to call with the token for its target
        /// features.
        #[inline(always)]
        pub(super) fn forward(_: $token, poly: &mut Poly) {
            // SAFETY: the token exists only after detection of the features
            // the kernel is compiled for.
            unsafe { forward_unchecked(poly) }
        }

        /// [`inverse_unchecked`], safe to call with the token for its target
        /// features.
        #[inline(always)]
        pub(super) fn inverse_product(_: $token, poly: &mut Poly) {
            // SAFETY: the token exists only after detection of the features
            // the kernel is compiled for.
            unsafe { inverse_unchecked::<false>(poly) }
        }

        /// [`unpack20_unchecked`], safe to call with the token for its target
        /// features.
        #[inline(always)]
        pub(super) fn unpack20(_: $token, poly: &mut Poly, bytes: &[u8; N * 20 / 8]) {
            // SAFETY: the token exists only after detection of the features
            // the kernel is compiled for.
            unsafe { unpack20_unchecked(poly, bytes) }
        }

        /// [`sample_matrix_block_unchecked`], safe to call with the token for
        /// its target features.
        #[inline(always)]
        pub(super) fn sample_matrix_block(
            _: $token,
            out: &mut [i32],
            bytes: &[u8; RATE_128],
        ) -> usize {
            // SAFETY: the token exists only after detection of the features
            // the kernel is compiled for.
            unsafe { sample_matrix_block_unchecked(out, bytes) }
        }
    };
}

/// Maps the lazily reduced output of the forward transform, below `2^31 -
/// 2^22` in magnitude, to `[0, q)`: subtracts the multiple of `q` nearest to
/// `x` by its quotient by `2^23`, which leaves less than `q`.
macro_rules! reduce {
    ($x:expr) => {{
        let x: V = $x;
        let t = shift_right!(add!(x, splat!(1 << 22)), 23);
        canonical!(sub!(x, mul_low!(t, splat!(Q))))
    }};
}

/// Butterflies `$bf` of the span of `$half` vectors over the vectors `$v`,
/// for each listed group `$g` with its first vectors `$i`: group `g` uses
/// `ZETAS[$k + g]` (`+`) or `ZETAS[$k - g]` (`-`). Spelled out so that every
/// index is a constant and the vectors stay in registers.
macro_rules! layer {
    ($bf:ident, $v:ident, $half:literal, $k:tt $sign:tt, $($g:literal: [$($i:literal)+])+) => {
        $({
            let root = zeta!($k $sign $g);
            $($bf!($v[$i], $v[$i + $half], root);)+
        })+
    };
}

// The macros' index arithmetic starts from literal zeros.
#[allow(clippy::identity_op)]
mod ymm {
    #[cfg(not(miri))]
    use core::arch::asm;
    use core::arch::x86_64::*;

    use super::*;
    use crate::x86_64::{load_i32s as load, load128, store_i32s as store};

    const W: usize = 8;
    type V = __m256i;

    macro_rules! add {
        ($a:expr, $b:expr) => {
            _mm256_add_epi32($a, $b)
        };
    }
    macro_rules! sub {
        ($a:expr, $b:expr) => {
            _mm256_sub_epi32($a, $b)
        };
    }
    macro_rules! add_wide {
        ($a:expr, $b:expr) => {
            _mm256_add_epi64($a, $b)
        };
    }
    macro_rules! sub_wide {
        ($a:expr, $b:expr) => {
            _mm256_sub_epi64($a, $b)
        };
    }
    macro_rules! mul_even {
        ($a:expr, $b:expr) => {
            _mm256_mul_epi32($a, $b)
        };
    }
    macro_rules! mul_low {
        ($a:expr, $b:expr) => {
            _mm256_mullo_epi32($a, $b)
        };
    }
    macro_rules! min_unsigned {
        ($a:expr, $b:expr) => {
            _mm256_min_epu32($a, $b)
        };
    }
    macro_rules! shift_right {
        ($a:expr, $n:literal) => {
            _mm256_srai_epi32::<$n>($a)
        };
    }
    macro_rules! splat {
        ($x:expr) => {
            _mm256_set1_epi32($x)
        };
    }
    macro_rules! zero {
        () => {
            _mm256_setzero_si256()
        };
    }
    /// The odd 32-bit lanes in the even positions.
    macro_rules! odd_to_even {
        ($a:expr) => {
            _mm256_castps_si256(_mm256_movehdup_ps(_mm256_castsi256_ps($a)))
        };
    }
    /// The high halves of the 64-bit lanes of `$even` in the even positions,
    /// and those of `$odd` in the odd ones.
    macro_rules! join {
        ($even:expr, $odd:expr) => {
            _mm256_blend_epi32::<0xAA>(odd_to_even!($even), $odd)
        };
    }

    /// `x`, hidden from the optimizer. LLVM would narrow a product whose low
    /// halves alone are used to 32 bits, and then extend it again for the next
    /// product with two shifts.
    #[inline]
    #[target_feature(enable = "avx2")]
    #[cfg_attr(miri, allow(unused_mut))]
    fn opaque(mut x: V) -> V {
        // SAFETY: the template is a comment, so it executes nothing and leaves
        // `x` as it is; the function's target feature enables the register
        // class.
        #[cfg(not(miri))]
        unsafe {
            asm!("/* {0} */", inout(ymm_reg) x, options(pure, nomem, nostack, preserves_flags));
        }
        x
    }

    kernels!(Avx2, "avx2");

    // The butterfly groups of the lanes after `spread!` for each span.
    const GROUPS4: [usize; W] = [0, 0, 0, 0, 1, 1, 1, 1];
    const GROUPS2: [usize; W] = [0, 0, 1, 1, 2, 2, 3, 3];
    const GROUPS1: [usize; W] = [0, 2, 1, 3, 4, 6, 5, 7];
    static FORWARD4: Roots<W, 16> = Roots::new(4, GROUPS4, false);
    static FORWARD2: Roots<W, 16> = Roots::new(2, GROUPS2, false);
    static FORWARD1: Roots<W, 16> = Roots::new(1, GROUPS1, false);
    static INVERSE4: Roots<W, 16> = Roots::new(4, GROUPS4, true);
    static INVERSE2: Roots<W, 16> = Roots::new(2, GROUPS2, true);
    static INVERSE1: Roots<W, 16> = Roots::new(1, GROUPS1, true);

    /// Moves the butterfly partners of span `$len` of a pair of vectors into
    /// matching lanes, from the layout of twice the span.
    macro_rules! spread {
        (4, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm256_permute2x128_si256::<0x20>(x, y);
            $b = _mm256_permute2x128_si256::<0x31>(x, y);
        }};
        (2, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm256_unpacklo_epi64(x, y);
            $b = _mm256_unpackhi_epi64(x, y);
        }};
        (1, $a:expr, $b:expr) => {{
            let (x, y) = (_mm256_castsi256_ps($a), _mm256_castsi256_ps($b));
            $a = _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(x, y));
            $b = _mm256_castps_si256(_mm256_shuffle_ps::<0xDD>(x, y));
        }};
    }

    /// The reverse of `spread!`.
    macro_rules! gather {
        (4, $a:expr, $b:expr) => {
            spread!(4, $a, $b)
        };
        (2, $a:expr, $b:expr) => {
            spread!(2, $a, $b)
        };
        (1, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm256_unpacklo_epi32(x, y);
            $b = _mm256_unpackhi_epi32(x, y);
        }};
    }

    #[target_feature(enable = "avx2")]
    fn forward_unchecked(poly: &mut Poly) {
        let rows = rows_mut(poly);
        // Spans 128, 64 and 32: the vectors `j, j + 4, ..` combine only
        // among themselves.
        for j in 0..4 {
            let mut v: [V; 8] = [
                load(&rows[j]),
                load(&rows[j + 4]),
                load(&rows[j + 8]),
                load(&rows[j + 12]),
                load(&rows[j + 16]),
                load(&rows[j + 20]),
                load(&rows[j + 24]),
                load(&rows[j + 28]),
            ];
            layer!(ct, v, 4, 1 +, 0: [0 1 2 3]);
            layer!(ct, v, 2, 2 +, 0: [0 1] 1: [4 5]);
            layer!(ct, v, 1, 4 +, 0: [0] 1: [2] 2: [4] 3: [6]);
            let [v0, v1, v2, v3, v4, v5, v6, v7] = v;
            store(&mut rows[j], v0);
            store(&mut rows[j + 4], v1);
            store(&mut rows[j + 8], v2);
            store(&mut rows[j + 12], v3);
            store(&mut rows[j + 16], v4);
            store(&mut rows[j + 20], v5);
            store(&mut rows[j + 24], v6);
            store(&mut rows[j + 28], v7);
        }
        // Spans 16 to 1 within each four vectors.
        for (m, [r0, r1, r2, r3]) in rows.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let (mut a, mut b, mut c, mut d) = (load(r0), load(r1), load(r2), load(r3));
            let root = zeta!(8 + m);
            ct!(a, c, root);
            ct!(b, d, root);
            ct!(a, b, zeta!(16 + 2 * m));
            ct!(c, d, zeta!(17 + 2 * m));
            macro_rules! pair {
                ($a:ident, $b:ident, $r0:ident, $r1:ident, $p:expr) => {
                    spread!(4, $a, $b);
                    ct!($a, $b, roots!(FORWARD4, $p));
                    spread!(2, $a, $b);
                    ct!($a, $b, roots!(FORWARD2, $p));
                    spread!(1, $a, $b);
                    ct!($a, $b, roots!(FORWARD1, $p));
                    $a = reduce!($a);
                    $b = reduce!($b);
                    gather!(1, $a, $b);
                    gather!(2, $a, $b);
                    gather!(4, $a, $b);
                    store($r0, $a);
                    store($r1, $b);
                };
            }
            pair!(a, b, r0, r1, 2 * m);
            pair!(c, d, r2, r3, 2 * m + 1);
        }
    }

    #[target_feature(enable = "avx2")]
    fn inverse_unchecked<const CENTERED: bool>(poly: &mut Poly) {
        let rows = rows_mut(poly);
        for (m, [r0, r1, r2, r3]) in rows.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let (mut a, mut b, mut c, mut d) = (load(r0), load(r1), load(r2), load(r3));
            macro_rules! pair {
                ($a:ident, $b:ident, $p:expr) => {
                    spread!(4, $a, $b);
                    spread!(2, $a, $b);
                    spread!(1, $a, $b);
                    gs!($a, $b, roots!(INVERSE1, $p));
                    gather!(1, $a, $b);
                    gs!($a, $b, roots!(INVERSE2, $p));
                    gather!(2, $a, $b);
                    gs!($a, $b, roots!(INVERSE4, $p));
                    gather!(4, $a, $b);
                };
            }
            pair!(a, b, 2 * m);
            pair!(c, d, 2 * m + 1);
            gs!(a, b, zeta!(31 - 2 * m));
            gs!(c, d, zeta!(30 - 2 * m));
            let root = zeta!(15 - m);
            gs!(a, c, root);
            gs!(b, d, root);
            store(r0, a);
            store(r1, b);
            store(r2, c);
            store(r3, d);
        }
        let scale = uniform!(INVERSE_SCALE, const { with_qinv(INVERSE_SCALE) });
        let last = uniform!(LAST_ROOT, const { with_qinv(LAST_ROOT) });
        for j in 0..4 {
            let mut v: [V; 8] = [
                load(&rows[j]),
                load(&rows[j + 4]),
                load(&rows[j + 8]),
                load(&rows[j + 12]),
                load(&rows[j + 16]),
                load(&rows[j + 20]),
                load(&rows[j + 24]),
                load(&rows[j + 28]),
            ];
            layer!(gs, v, 1, 7 -, 0: [0] 1: [2] 2: [4] 3: [6]);
            layer!(gs, v, 2, 3 -, 0: [0 1] 1: [4 5]);
            let [
                mut v0,
                mut v1,
                mut v2,
                mut v3,
                mut v4,
                mut v5,
                mut v6,
                mut v7,
            ] = v;
            gs_last!(CENTERED, v0, v4, scale, last);
            gs_last!(CENTERED, v1, v5, scale, last);
            gs_last!(CENTERED, v2, v6, scale, last);
            gs_last!(CENTERED, v3, v7, scale, last);
            store(&mut rows[j], v0);
            store(&mut rows[j + 4], v1);
            store(&mut rows[j + 8], v2);
            store(&mut rows[j + 12], v3);
            store(&mut rows[j + 16], v4);
            store(&mut rows[j + 20], v5);
            store(&mut rows[j + 24], v6);
            store(&mut rows[j + 28], v7);
        }
    }

    /// Eight coefficients from twenty bytes at a time.
    #[target_feature(enable = "avx2")]
    fn unpack20_unchecked(poly: &mut Poly, bytes: &[u8; N * 20 / 8]) {
        // The three bytes that hold each coefficient; the high half of the
        // vector starts at byte 4, so its first coefficient is at 6.
        let spread = _mm256_setr_epi8(
            0, 1, 2, -1, 2, 3, 4, -1, 5, 6, 7, -1, 7, 8, 9, -1, 6, 7, 8, -1, 8, 9, 10, -1, 11, 12,
            13, -1, 13, 14, 15, -1,
        );
        let shift = _mm256_setr_epi32(0, 4, 0, 4, 0, 4, 0, 4);
        let field = _mm256_set1_epi32(0xf_ffff);
        for (row, group) in rows_mut(poly).iter_mut().zip(bytes.as_chunks::<20>().0) {
            let low = load128(group.first_chunk().expect("sixteen bytes"));
            let high = load128(group.last_chunk().expect("sixteen bytes"));
            let x = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(low), high);
            let x = _mm256_srlv_epi32(_mm256_shuffle_epi8(x, spread), shift);
            store(row, _mm256_and_si256(x, field));
        }
    }

    /// Eight candidates (24 bytes) at a time. All but one in a thousand are
    /// accepted, so groups with a rejection and the end of `out` go through
    /// the portable code.
    #[target_feature(enable = "avx2")]
    fn sample_matrix_block_unchecked(out: &mut [i32], bytes: &[u8; RATE_128]) -> usize {
        // The three bytes of each candidate; the high half of the vector
        // starts at byte 8, so its first candidate is at 4.
        let spread = _mm256_setr_epi8(
            0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1, 4, 5, 6, -1, 7, 8, 9, -1, 10, 11,
            12, -1, 13, 14, 15, -1,
        );
        let (field, q) = (_mm256_set1_epi32(0x7f_ffff), _mm256_set1_epi32(Q));
        let mut used = 0;
        for group in bytes.as_chunks::<24>().0 {
            let tail = &mut out[used..];
            if let Some(slots) = tail.first_chunk_mut() {
                let low = load128(group.first_chunk().expect("sixteen bytes"));
                let high = load128(group.last_chunk().expect("sixteen bytes"));
                let x = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(low), high);
                let x = _mm256_and_si256(_mm256_shuffle_epi8(x, spread), field);
                if _mm256_movemask_epi8(_mm256_cmpgt_epi32(q, x)) == -1 {
                    store(slots, x);
                    used += 8;
                    continue;
                }
            }
            used += accept_candidates(tail, matrix_candidates(group));
        }
        used
    }
}

// The macros' index arithmetic starts from literal zeros.
#[allow(clippy::identity_op)]
mod zmm {
    #[cfg(not(miri))]
    use core::arch::asm;
    use core::arch::x86_64::*;

    use super::*;
    use crate::x86_64::{
        load_i32s512 as load, load_part512, load512, store_i32s512 as store, store_part_i32s512,
    };

    const W: usize = 16;
    type V = __m512i;

    macro_rules! add {
        ($a:expr, $b:expr) => {
            _mm512_add_epi32($a, $b)
        };
    }
    macro_rules! sub {
        ($a:expr, $b:expr) => {
            _mm512_sub_epi32($a, $b)
        };
    }
    macro_rules! add_wide {
        ($a:expr, $b:expr) => {
            _mm512_add_epi64($a, $b)
        };
    }
    macro_rules! sub_wide {
        ($a:expr, $b:expr) => {
            _mm512_sub_epi64($a, $b)
        };
    }
    macro_rules! mul_even {
        ($a:expr, $b:expr) => {
            _mm512_mul_epi32($a, $b)
        };
    }
    macro_rules! mul_low {
        ($a:expr, $b:expr) => {
            _mm512_mullo_epi32($a, $b)
        };
    }
    macro_rules! min_unsigned {
        ($a:expr, $b:expr) => {
            _mm512_min_epu32($a, $b)
        };
    }
    macro_rules! shift_right {
        ($a:expr, $n:literal) => {
            _mm512_srai_epi32::<$n>($a)
        };
    }
    macro_rules! splat {
        ($x:expr) => {
            _mm512_set1_epi32($x)
        };
    }
    macro_rules! zero {
        () => {
            _mm512_setzero_si512()
        };
    }
    /// The odd 32-bit lanes in the even positions.
    macro_rules! odd_to_even {
        ($a:expr) => {
            _mm512_srli_epi64::<32>($a)
        };
    }
    /// The high halves of the 64-bit lanes of `$even` in the even positions,
    /// and those of `$odd` in the odd ones.
    macro_rules! join {
        ($even:expr, $odd:expr) => {
            _mm512_mask_shuffle_epi32::<0b11_11_01_01>($odd, 0x5555, $even)
        };
    }

    /// `x`, hidden from the optimizer. LLVM would narrow a product whose low
    /// halves alone are used to 32 bits, and then extend it again for the next
    /// product with two shifts.
    #[inline]
    #[target_feature(enable = "avx512f")]
    #[cfg_attr(miri, allow(unused_mut))]
    fn opaque(mut x: V) -> V {
        // SAFETY: the template is a comment, so it executes nothing and leaves
        // `x` as it is; the function's target feature enables the register
        // class.
        #[cfg(not(miri))]
        unsafe {
            asm!("/* {0} */", inout(zmm_reg) x, options(pure, nomem, nostack, preserves_flags));
        }
        x
    }

    kernels!(Avx512Vbmi2, "avx2,avx512f,avx512bw,avx512vbmi,avx512vbmi2");

    // The butterfly groups of the lanes after `spread!` for each span.
    const GROUPS8: [usize; W] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];
    const GROUPS4: [usize; W] = [0, 0, 0, 0, 2, 2, 2, 2, 1, 1, 1, 1, 3, 3, 3, 3];
    const GROUPS2: [usize; W] = [0, 0, 1, 1, 4, 4, 5, 5, 2, 2, 3, 3, 6, 6, 7, 7];
    const GROUPS1: [usize; W] = [0, 2, 1, 3, 8, 10, 9, 11, 4, 6, 5, 7, 12, 14, 13, 15];
    static FORWARD8: Roots<W, 8> = Roots::new(8, GROUPS8, false);
    static FORWARD4: Roots<W, 8> = Roots::new(4, GROUPS4, false);
    static FORWARD2: Roots<W, 8> = Roots::new(2, GROUPS2, false);
    static FORWARD1: Roots<W, 8> = Roots::new(1, GROUPS1, false);
    static INVERSE8: Roots<W, 8> = Roots::new(8, GROUPS8, true);
    static INVERSE4: Roots<W, 8> = Roots::new(4, GROUPS4, true);
    static INVERSE2: Roots<W, 8> = Roots::new(2, GROUPS2, true);
    static INVERSE1: Roots<W, 8> = Roots::new(1, GROUPS1, true);

    /// Moves the butterfly partners of span `$len` of a pair of vectors into
    /// matching lanes, from the layout of twice the span.
    macro_rules! spread {
        (8, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm512_shuffle_i64x2::<0x44>(x, y);
            $b = _mm512_shuffle_i64x2::<0xEE>(x, y);
        }};
        (4, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm512_shuffle_i64x2::<0x88>(x, y);
            $b = _mm512_shuffle_i64x2::<0xDD>(x, y);
        }};
        (2, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm512_unpacklo_epi64(x, y);
            $b = _mm512_unpackhi_epi64(x, y);
        }};
        (1, $a:expr, $b:expr) => {{
            let (x, y) = (_mm512_castsi512_ps($a), _mm512_castsi512_ps($b));
            $a = _mm512_castps_si512(_mm512_shuffle_ps::<0x88>(x, y));
            $b = _mm512_castps_si512(_mm512_shuffle_ps::<0xDD>(x, y));
        }};
    }

    /// The reverse of `spread!`.
    macro_rules! gather {
        (8, $a:expr, $b:expr) => {
            spread!(8, $a, $b)
        };
        (4, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            let low = _mm512_setr_epi64(0, 1, 8, 9, 2, 3, 10, 11);
            let high = _mm512_setr_epi64(4, 5, 12, 13, 6, 7, 14, 15);
            $a = _mm512_permutex2var_epi64(x, low, y);
            $b = _mm512_permutex2var_epi64(x, high, y);
        }};
        (2, $a:expr, $b:expr) => {
            spread!(2, $a, $b)
        };
        (1, $a:expr, $b:expr) => {{
            let (x, y) = ($a, $b);
            $a = _mm512_unpacklo_epi32(x, y);
            $b = _mm512_unpackhi_epi32(x, y);
        }};
    }

    macro_rules! load_all {
        ($rows:expr) => {{
            let rows: &[[i32; W]; N / W] = $rows.first_chunk().expect("sixteen rows");
            [
                load(&rows[0]),
                load(&rows[1]),
                load(&rows[2]),
                load(&rows[3]),
                load(&rows[4]),
                load(&rows[5]),
                load(&rows[6]),
                load(&rows[7]),
                load(&rows[8]),
                load(&rows[9]),
                load(&rows[10]),
                load(&rows[11]),
                load(&rows[12]),
                load(&rows[13]),
                load(&rows[14]),
                load(&rows[15]),
            ]
        }};
    }

    /// Runs `$pair!(i, i + 1, i / 2)` for the eight vector pairs.
    macro_rules! each_pair {
        ($pair:ident) => {
            $pair!(0, 1, 0);
            $pair!(2, 3, 1);
            $pair!(4, 5, 2);
            $pair!(6, 7, 3);
            $pair!(8, 9, 4);
            $pair!(10, 11, 5);
            $pair!(12, 13, 6);
            $pair!(14, 15, 7);
        };
    }

    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
    fn forward_unchecked(poly: &mut Poly) {
        let rows = rows_mut(poly);
        let mut v: [V; 16] = load_all!(rows);
        layer!(ct, v, 8, 1 +, 0: [0 1 2 3 4 5 6 7]);
        layer!(ct, v, 4, 2 +, 0: [0 1 2 3] 1: [8 9 10 11]);
        layer!(ct, v, 2, 4 +, 0: [0 1] 1: [4 5] 2: [8 9] 3: [12 13]);
        layer!(ct, v, 1, 8 +, 0: [0] 1: [2] 2: [4] 3: [6] 4: [8] 5: [10] 6: [12] 7: [14]);
        macro_rules! pair {
            ($i:literal, $j:literal, $m:literal) => {
                let (mut a, mut b) = (v[$i], v[$j]);
                spread!(8, a, b);
                ct!(a, b, roots!(FORWARD8, $m));
                spread!(4, a, b);
                ct!(a, b, roots!(FORWARD4, $m));
                spread!(2, a, b);
                ct!(a, b, roots!(FORWARD2, $m));
                spread!(1, a, b);
                ct!(a, b, roots!(FORWARD1, $m));
                a = reduce!(a);
                b = reduce!(b);
                gather!(1, a, b);
                gather!(2, a, b);
                gather!(4, a, b);
                gather!(8, a, b);
                store(&mut rows[$i], a);
                store(&mut rows[$j], b);
            };
        }
        each_pair!(pair);
    }

    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
    fn inverse_unchecked<const CENTERED: bool>(poly: &mut Poly) {
        let rows = rows_mut(poly);
        let mut v: [V; 16] = load_all!(rows);
        macro_rules! pair {
            ($i:literal, $j:literal, $m:literal) => {
                let (mut a, mut b) = (v[$i], v[$j]);
                spread!(8, a, b);
                spread!(4, a, b);
                spread!(2, a, b);
                spread!(1, a, b);
                gs!(a, b, roots!(INVERSE1, $m));
                gather!(1, a, b);
                gs!(a, b, roots!(INVERSE2, $m));
                gather!(2, a, b);
                gs!(a, b, roots!(INVERSE4, $m));
                gather!(4, a, b);
                gs!(a, b, roots!(INVERSE8, $m));
                gather!(8, a, b);
                (v[$i], v[$j]) = (a, b);
            };
        }
        each_pair!(pair);
        layer!(gs, v, 1, 15 -, 0: [0] 1: [2] 2: [4] 3: [6] 4: [8] 5: [10] 6: [12] 7: [14]);
        layer!(gs, v, 2, 7 -, 0: [0 1] 1: [4 5] 2: [8 9] 3: [12 13]);
        layer!(gs, v, 4, 3 -, 0: [0 1 2 3] 1: [8 9 10 11]);
        let scale = uniform!(INVERSE_SCALE, const { with_qinv(INVERSE_SCALE) });
        let last = uniform!(LAST_ROOT, const { with_qinv(LAST_ROOT) });
        macro_rules! last {
            ($($i:literal)+) => {
                $(
                    let (mut a, mut b) = (v[$i], v[$i + 8]);
                    gs_last!(CENTERED, a, b, scale, last);
                    store(&mut rows[$i], a);
                    store(&mut rows[$i + 8], b);
                )+
            };
        }
        last!(0 1 2 3 4 5 6 7);
    }

    /// Sixteen coefficients from forty bytes at a time.
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
    fn unpack20_unchecked(poly: &mut Poly, bytes: &[u8; N * 20 / 8]) {
        /// The three bytes that hold each coefficient, and one that is
        /// masked out.
        const SPREAD: [u8; 64] = {
            let mut spread = [0; 64];
            let mut i = 0;
            while i < 64 {
                spread[i] = (i / 4 * 20 / 8 + i % 4) as u8;
                i += 1;
            }
            spread
        };
        let spread = load512(&SPREAD);
        let field = _mm512_set1_epi32(0xf_ffff);
        for (row, group) in rows_mut(poly).iter_mut().zip(bytes.as_chunks::<40>().0) {
            let x = _mm512_permutexvar_epi8(spread, load_part512(group));
            let x = _mm512_mask_srli_epi32::<4>(x, 0xAAAA, x);
            store(row, _mm512_and_si512(x, field));
        }
    }

    /// Sixteen candidates (48 bytes) at a time, packed with `vpcompressd`,
    /// whose timing may depend on the candidates: they are public.
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vbmi,avx512vbmi2")]
    fn sample_matrix_block_unchecked(out: &mut [i32], bytes: &[u8; RATE_128]) -> usize {
        /// The three bytes of each candidate, and one that is masked out.
        const SPREAD: [u8; 64] = {
            let mut spread = [0; 64];
            let mut i = 0;
            while i < 64 {
                spread[i] = (i / 4 * 3 + i % 4) as u8;
                i += 1;
            }
            spread
        };
        let spread = load512(&SPREAD);
        let (field, q) = (_mm512_set1_epi32(0x7f_ffff), _mm512_set1_epi32(Q));
        let mut used = 0;
        for group in bytes.chunks(48) {
            let x = _mm512_permutexvar_epi8(spread, load_part512(group));
            let x = _mm512_and_si512(x, field);
            let present = ((1u32 << (group.len() / 3)) - 1) as u16;
            let accepted = _mm512_mask_cmplt_epu32_mask(present, x, q);
            let slots = &mut out[used..];
            let count = slots.len().min(accepted.count_ones() as usize);
            let packed = _mm512_maskz_compress_epi32(accepted, x);
            store_part_i32s512(&mut slots[..count], packed);
            used += count;
        }
        used
    }
}
