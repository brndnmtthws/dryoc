#!/usr/bin/env python3
"""Generates `ladder_aarch64.rs`, one step of the X25519 Montgomery ladder for
AArch64 as a single `asm!` block in which the two halves of the step run on
different execution units at once:

- the doubling `(x2, z2) -> (x2', z2')` on the general-purpose registers, in
  the four 64-bit limbs of `fe64_aarch64.rs` (multiplier and flag pipes);
- the differential addition `(x2, z2, x3, z3) -> (x3', z3')` on NEON, two
  field elements side by side in the two 32-bit lanes of ten radix-2^25.5
  limb vectors (vector multiplier pipes, which the scalar code leaves idle).

The differential addition is symmetric in its two input points, so only the
doubling's input depends on the ladder's swap bit: the scalar half selects it
with a mask. Each half hands its outputs to the other through the frame:
the scalar half writes `a = x2' + z2'` and `b = x2' - z2'` as limb pairs for
the next step's vector product, the vector half writes `(x3', z3')` packed
into radix-2^51 words for the next step's scalar selection. Neither half
reads anything the other writes in the same step, so the two instruction
streams are merged in proportion and overlap in the out-of-order window.

Run from the repository root: `python3 src/fe25519/ladder_aarch64.py` writes
the file, `--check` instead fails unless the file matches the output. The
script first checks every frame access and register the step uses, proves
the limb bounds of every frame the ladder can reach by interval analysis
(`prove`), and simulates the generated step on random and extreme inputs
against integer arithmetic modulo `2^255 - 19`; the crate's tests check the
kernel again.
"""

import random
import re
import sys
from itertools import pairwise, zip_longest
from pathlib import Path

P = (1 << 255) - 19
M64 = (1 << 64) - 1

# ---------------------------------------------------------------- frame ----
# Byte offsets from the frame pointer (x0). Scalar field elements are four
# u64 words. A vector value is two field elements side by side: limb `i` is
# the pair of 32-bit lanes `[element 0, element 1]`, and a register holds the
# limb pairs `2q` and `2q + 1` in its low and high halves.
X2 = 0  # scalar x2
Z2 = 32  # scalar z2
# Bytes 64..96 are unused.
AA = 96  # scalar aa
BB = 128  # scalar bb
WP = 160  # (x3, z3) as five 16-byte pairs of radix-2^51 words
W = 240  # (x3, z3) limb pairs
ABD = 320  # (a, b) limb pairs, the odd limbs doubled
# (a, b) limb pairs 0..9, then limb 0 again; pair 1 starts a 16-byte word.
ABS = 408
TB = 496  # x1's multiples by column: ten rows of five pairs (48 bytes each)
CONST = 976  # constants (see `CONSTANTS`)

# 2p in radix 2^25.5: limb 0, odd limbs, even limbs.
TWO_P = [(1 << 27) - 38, (1 << 26) - 2, (1 << 27) - 2]

M32 = (1 << 32) - 1


def quad(a, b, c, d):
    """A 16-byte vector constant from its four 32-bit lanes."""
    return a | (b << 32) | (c << 64) | (d << 96)


# Vector constants, 16 bytes each, and the scalar half's 2p limbs.
CONSTANTS = {
    "C19": quad(19, 19, 19, 19),
    "C38H": quad(0, 0, 38, 38),
    # `x + (rev(x) ^ M) + K` is `[x0 - x1 + 2p, x0 + x1]` with these...
    "DC_M": quad(M32, 0, M32, 0),
    "DC_K0": quad(TWO_P[0] + 1, 0, TWO_P[1] + 1, 0),
    "DC_K": quad(TWO_P[2] + 1, 0, TWO_P[1] + 1, 0),
    # ...and `[x0 + x1, x1 - x0 + 2p]` with these.
    "S_M": quad(0, M32, 0, M32),
    "S_K0": quad(0, TWO_P[0] + 1, 0, TWO_P[1] + 1),
    "S_K": quad(0, TWO_P[2] + 1, 0, TWO_P[1] + 1),
    "M26": ((1 << 26) - 1) * ((1 << 64) + 1),
    "M25": ((1 << 25) - 1) * ((1 << 64) + 1),
    "BIAS": TWO_P[0] | (TWO_P[1] << 64),
    "BIAS_E": TWO_P[2],
}
OFF = {name: CONST + 16 * n for n, name in enumerate(CONSTANTS)}
FRAME_BYTES = CONST + 16 * len(CONSTANTS)
assert FRAME_BYTES % 16 == 0

# The frame's regions as `(name, offset, bytes)`: every access lies within
# one of them (`check_frame`).
REGIONS = [
    ("X2", X2, 32),
    ("Z2", Z2, 32),
    ("AA", AA, 32),
    ("BB", BB, 32),
    ("WP", WP, 80),
    ("W", W, 80),
    ("ABD", ABD, 80),
    ("ABS", ABS, 88),
    ("TB", TB, 480),
    ("CONST", CONST, FRAME_BYTES - CONST),
]
for (_, a, n), (_, b, _) in pairwise(REGIONS):
    assert a + n <= b


def klass(i):
    return 0 if i == 0 else 1 if i % 2 else 2


def bits(i):
    return 25 if i % 2 else 26


# --------------------------------------------------------- scalar stream ----
# Register groups of four; `x28` holds 38 and `x1` the swap mask.
G = [[f"x{r}" for r in range(b, b + 4)] for b in (2, 6, 10, 14, 20, 24)]
K = "x28"


class Word(str):
    """An instruction of the four-limb field arithmetic modulo `2^256 - 38`
    (`fe64_aarch64.rs`): its words take any 64-bit value and wrap into the
    flags by design, so `prove` treats its result as any word."""


class Wraps(str):
    """A 32-bit lane addition that may wrap once by design: the mix's `x +
    (~y + 2p + 1)`, which is `x - y + 2p` modulo 2^32 (`v_mix`). Every
    other lane result must fit its lane."""


def word_arithmetic(f):
    """Marks the instructions `f` returns as `Word`s."""

    def marked(*args):
        return [Word(ins) for ins in f(*args)]

    return marked


def ld4(g, off):
    return [f"ldp {g[0]}, {g[1]}, [x0, #{off}]", f"ldp {g[2]}, {g[3]}, [x0, #{off + 16}]"]


def st4(g, off):
    return [f"stp {g[0]}, {g[1]}, [x0, #{off}]", f"stp {g[2]}, {g[3]}, [x0, #{off + 16}]"]


def fold_carry(t, c):
    """`t += 38 * c` for a small `c`, then one more 38 for a carry out."""
    return [
        f"mul {c}, {c}, {K}",
        f"adds {t[0]}, {t[0]}, {c}",
        f"adcs {t[1]}, {t[1]}, xzr",
        f"adcs {t[2]}, {t[2]}, xzr",
        f"adcs {t[3]}, {t[3]}, xzr",
        f"csel {c}, {K}, xzr, cs",
        f"add {t[0]}, {t[0]}, {c}",
    ]


@word_arithmetic
def s_add(t, a, b, c):
    return [
        f"adds {t[0]}, {a[0]}, {b[0]}",
        f"adcs {t[1]}, {a[1]}, {b[1]}",
        f"adcs {t[2]}, {a[2]}, {b[2]}",
        f"adcs {t[3]}, {a[3]}, {b[3]}",
        f"csel {c}, {K}, xzr, cs",
        f"adds {t[0]}, {t[0]}, {c}",
        f"adcs {t[1]}, {t[1]}, xzr",
        f"adcs {t[2]}, {t[2]}, xzr",
        f"adcs {t[3]}, {t[3]}, xzr",
        f"csel {c}, {K}, xzr, cs",
        f"add {t[0]}, {t[0]}, {c}",
    ]


@word_arithmetic
def s_sub(t, a, b, c):
    return [
        f"subs {t[0]}, {a[0]}, {b[0]}",
        f"sbcs {t[1]}, {a[1]}, {b[1]}",
        f"sbcs {t[2]}, {a[2]}, {b[2]}",
        f"sbcs {t[3]}, {a[3]}, {b[3]}",
        f"csel {c}, {K}, xzr, cc",
        f"subs {t[0]}, {t[0]}, {c}",
        f"sbcs {t[1]}, {t[1]}, xzr",
        f"sbcs {t[2]}, {t[2]}, xzr",
        f"sbcs {t[3]}, {t[3]}, xzr",
        f"csel {c}, {K}, xzr, cc",
        f"sub {t[0]}, {t[0]}, {c}",
    ]


@word_arithmetic
def s_mul(t, a, b, tmp):
    """`t = a * b` (`fe64_aarch64.rs`'s `mul`); `tmp` is ten registers."""
    t4, t5, u2, u3, u4, u5, u6, u7, x, y = tmp
    t0, t1, t2, t3 = t
    out = [
        f"mul {t0}, {a[0]}, {b[0]}",
        f"umulh {y}, {a[0]}, {b[0]}",
        f"mul {x}, {a[0]}, {b[1]}",
        f"adds {t1}, {x}, {y}",
        f"umulh {y}, {a[0]}, {b[1]}",
        f"mul {x}, {a[0]}, {b[2]}",
        f"adcs {t2}, {x}, {y}",
        f"umulh {y}, {a[0]}, {b[2]}",
        f"mul {x}, {a[0]}, {b[3]}",
        f"adcs {t3}, {x}, {y}",
        f"umulh {y}, {a[0]}, {b[3]}",
        f"adc {t4}, {y}, xzr",
        f"mul {x}, {a[1]}, {b[0]}",
        f"adds {t1}, {t1}, {x}",
        f"mul {x}, {a[1]}, {b[1]}",
        f"adcs {t2}, {t2}, {x}",
        f"mul {x}, {a[1]}, {b[2]}",
        f"adcs {t3}, {t3}, {x}",
        f"mul {x}, {a[1]}, {b[3]}",
        f"adcs {t4}, {t4}, {x}",
        f"adc {t5}, xzr, xzr",
        f"umulh {x}, {a[1]}, {b[0]}",
        f"adds {t2}, {t2}, {x}",
        f"umulh {x}, {a[1]}, {b[1]}",
        f"adcs {t3}, {t3}, {x}",
        f"umulh {x}, {a[1]}, {b[2]}",
        f"adcs {t4}, {t4}, {x}",
        f"umulh {x}, {a[1]}, {b[3]}",
        f"adc {t5}, {t5}, {x}",
        f"mul {u2}, {a[2]}, {b[0]}",
        f"umulh {y}, {a[2]}, {b[0]}",
        f"mul {x}, {a[2]}, {b[1]}",
        f"adds {u3}, {x}, {y}",
        f"umulh {y}, {a[2]}, {b[1]}",
        f"mul {x}, {a[2]}, {b[2]}",
        f"adcs {u4}, {x}, {y}",
        f"umulh {y}, {a[2]}, {b[2]}",
        f"mul {x}, {a[2]}, {b[3]}",
        f"adcs {u5}, {x}, {y}",
        f"umulh {y}, {a[2]}, {b[3]}",
        f"adc {u6}, {y}, xzr",
        f"mul {x}, {a[3]}, {b[0]}",
        f"adds {u3}, {u3}, {x}",
        f"mul {x}, {a[3]}, {b[1]}",
        f"adcs {u4}, {u4}, {x}",
        f"mul {x}, {a[3]}, {b[2]}",
        f"adcs {u5}, {u5}, {x}",
        f"mul {x}, {a[3]}, {b[3]}",
        f"adcs {u6}, {u6}, {x}",
        f"adc {u7}, xzr, xzr",
        f"umulh {x}, {a[3]}, {b[0]}",
        f"adds {u4}, {u4}, {x}",
        f"umulh {x}, {a[3]}, {b[1]}",
        f"adcs {u5}, {u5}, {x}",
        f"umulh {x}, {a[3]}, {b[2]}",
        f"adcs {u6}, {u6}, {x}",
        f"umulh {x}, {a[3]}, {b[3]}",
        f"adc {u7}, {u7}, {x}",
        f"adds {t2}, {t2}, {u2}",
        f"adcs {t3}, {t3}, {u3}",
        f"adcs {t4}, {t4}, {u4}",
        f"adcs {t5}, {t5}, {u5}",
        f"adcs {u6}, {u6}, xzr",
        f"adc {u7}, {u7}, xzr",
        f"mul {x}, {t4}, {K}",
        f"adds {t0}, {t0}, {x}",
        f"mul {x}, {t5}, {K}",
        f"adcs {t1}, {t1}, {x}",
        f"mul {x}, {u6}, {K}",
        f"adcs {t2}, {t2}, {x}",
        f"mul {x}, {u7}, {K}",
        f"adcs {t3}, {t3}, {x}",
        f"adc {y}, xzr, xzr",
        f"umulh {x}, {t4}, {K}",
        f"adds {t1}, {t1}, {x}",
        f"umulh {x}, {t5}, {K}",
        f"adcs {t2}, {t2}, {x}",
        f"umulh {x}, {u6}, {K}",
        f"adcs {t3}, {t3}, {x}",
        f"umulh {x}, {u7}, {K}",
        f"adc {y}, {y}, {x}",
    ]
    return out + fold_carry(t, y)


@word_arithmetic
def s_square(t, a, tmp):
    """`t = a^2` (`fe64_aarch64.rs`'s `square`); `tmp` is twelve registers."""
    t4, t5, t6, t7, l0, l1, l2, l3, h0, h1, h2, h3 = tmp
    t0, t1, t2, t3 = t
    out = [
        f"mul {t1}, {a[0]}, {a[1]}",
        f"umulh {h0}, {a[0]}, {a[1]}",
        f"mul {l1}, {a[0]}, {a[2]}",
        f"umulh {h1}, {a[0]}, {a[2]}",
        f"mul {l2}, {a[0]}, {a[3]}",
        f"umulh {t4}, {a[0]}, {a[3]}",
        f"adds {t2}, {h0}, {l1}",
        f"adcs {t3}, {h1}, {l2}",
        f"adc {t4}, {t4}, xzr",
        f"mul {l0}, {a[1]}, {a[2]}",
        f"umulh {h0}, {a[1]}, {a[2]}",
        f"mul {l1}, {a[1]}, {a[3]}",
        f"umulh {h1}, {a[1]}, {a[3]}",
        f"adds {t3}, {t3}, {l0}",
        f"adcs {t4}, {t4}, {l1}",
        f"adc {t5}, xzr, xzr",
        f"adds {t4}, {t4}, {h0}",
        f"adc {t5}, {t5}, {h1}",
        f"mul {l0}, {a[2]}, {a[3]}",
        f"umulh {h0}, {a[2]}, {a[3]}",
        f"adds {t5}, {t5}, {l0}",
        f"adc {t6}, {h0}, xzr",
        f"adds {t1}, {t1}, {t1}",
        f"adcs {t2}, {t2}, {t2}",
        f"adcs {t3}, {t3}, {t3}",
        f"adcs {t4}, {t4}, {t4}",
        f"adcs {t5}, {t5}, {t5}",
        f"adcs {t6}, {t6}, {t6}",
        f"adc {t7}, xzr, xzr",
        f"mul {t0}, {a[0]}, {a[0]}",
        f"umulh {h0}, {a[0]}, {a[0]}",
        f"mul {l1}, {a[1]}, {a[1]}",
        f"umulh {h1}, {a[1]}, {a[1]}",
        f"mul {l2}, {a[2]}, {a[2]}",
        f"umulh {h2}, {a[2]}, {a[2]}",
        f"mul {l3}, {a[3]}, {a[3]}",
        f"umulh {h3}, {a[3]}, {a[3]}",
        f"adds {t1}, {t1}, {h0}",
        f"adcs {t2}, {t2}, {l1}",
        f"adcs {t3}, {t3}, {h1}",
        f"adcs {t4}, {t4}, {l2}",
        f"adcs {t5}, {t5}, {h2}",
        f"adcs {t6}, {t6}, {l3}",
        f"adc {t7}, {t7}, {h3}",
        f"mul {l0}, {t4}, {K}",
        f"umulh {h0}, {t4}, {K}",
        f"mul {l1}, {t5}, {K}",
        f"umulh {h1}, {t5}, {K}",
        f"mul {l2}, {t6}, {K}",
        f"umulh {h2}, {t6}, {K}",
        f"mul {l3}, {t7}, {K}",
        f"umulh {h3}, {t7}, {K}",
        f"adds {t0}, {t0}, {l0}",
        f"adcs {t1}, {t1}, {l1}",
        f"adcs {t2}, {t2}, {l2}",
        f"adcs {t3}, {t3}, {l3}",
        f"adc {t4}, xzr, xzr",
        f"adds {t1}, {t1}, {h0}",
        f"adcs {t2}, {t2}, {h1}",
        f"adcs {t3}, {t3}, {h2}",
        f"adc {t4}, {t4}, {h3}",
    ]
    return out + fold_carry(t, t4)


@word_arithmetic
def s_mul121666_add(t, a, b, tmp):
    """`t = 121666 * a + b`; `tmp` is eight registers."""
    t4, l1, l2, l3, h0, h1, h2, m = tmp
    t0, t1, t2, t3 = t
    out = [
        f"mov {m}, #0xdb42",
        f"movk {m}, #0x1, lsl #16",
        f"mul {t0}, {a[0]}, {m}",
        f"umulh {h0}, {a[0]}, {m}",
        f"mul {l1}, {a[1]}, {m}",
        f"umulh {h1}, {a[1]}, {m}",
        f"mul {l2}, {a[2]}, {m}",
        f"umulh {h2}, {a[2]}, {m}",
        f"mul {l3}, {a[3]}, {m}",
        f"umulh {t4}, {a[3]}, {m}",
        f"adds {t1}, {l1}, {h0}",
        f"adcs {t2}, {l2}, {h1}",
        f"adcs {t3}, {l3}, {h2}",
        f"adc {t4}, {t4}, xzr",
        f"adds {t0}, {t0}, {b[0]}",
        f"adcs {t1}, {t1}, {b[1]}",
        f"adcs {t2}, {t2}, {b[2]}",
        f"adcs {t3}, {t3}, {b[3]}",
        f"adc {t4}, {t4}, xzr",
    ]
    return out + fold_carry(t, t4)


@word_arithmetic
def s_pack51(o, r, t, u):
    """Four 64-bit words `o` from five radix-2^51 words `r`: their weighted
    sum modulo 2^256, which is the sum itself when that is below 2^256 (as
    `prove` shows the frame's are)."""
    return [
        f"adds {o[0]}, {r[0]}, {r[1]}, lsl #51",
        f"lsr {t}, {r[1]}, #13",
        f"lsl {u}, {r[2]}, #38",
        f"adcs {o[1]}, {t}, {u}",
        f"lsr {t}, {r[2]}, #26",
        f"lsl {u}, {r[3]}, #25",
        f"adcs {o[2]}, {t}, {u}",
        f"lsr {t}, {r[3]}, #39",
        f"lsl {u}, {r[4]}, #12",
        f"adc {o[3]}, {t}, {u}",
    ]


def s_limb(r, w, i, top):
    """Radix-2^25.5 limb `i` of the four words `w` into `r`; bit 255 (`top`)
    folds into limb 0 as 19."""
    return [
        [
            f"and {r}, {w[0]}, #0x3ffffff",
            f"add {r}, {r}, {top}",
            f"add {r}, {r}, {top}, lsl #1",
            f"add {r}, {r}, {top}, lsl #4",
        ],
        [f"ubfx {r}, {w[0]}, #26, #25"],
        [f"extr {r}, {w[1]}, {w[0]}, #51", f"and {r}, {r}, #0x3ffffff"],
        [f"ubfx {r}, {w[1]}, #13, #25"],
        [f"lsr {r}, {w[1]}, #38"],
        [f"and {r}, {w[2]}, #0x1ffffff"],
        [f"ubfx {r}, {w[2]}, #25, #26"],
        [f"extr {r}, {w[3]}, {w[2]}, #51", f"and {r}, {r}, #0x1ffffff"],
        [f"ubfx {r}, {w[3]}, #12, #26"],
        [f"ubfx {r}, {w[3]}, #38, #25"],
    ][i]


def scalar_stream():
    """The doubling half of the step. Returns `(instructions, first index
    after the last read of WP, index of the first write of ABD/ABS)`."""
    g0, g1, g2, g3, g4, g5 = G
    s = [f"mov {K}, #38"]
    # (x3, z3) from the vector half's radix-2^51 words: x3 -> g2, z3 -> g3.
    r = g0 + [g1[0]]
    for lane, dst in ((0, g2), (1, g3)):
        s += [f"ldr {r[m]}, [x0, #{WP + 16 * m + 8 * lane}]" for m in range(5)]
        s += s_pack51(dst, r, g1[1], g1[2])
    wp_read_end = len(s)
    # Select the doubling's input: (x3, z3) under the mask, else (x2, z2).
    s += ld4(g0, X2) + ld4(g1, Z2)
    # x1 is zero or all ones: subtracting one sets carry exactly for a swap.
    s.append(Word(f"subs {g4[0]}, x1, #1"))
    for own, other in ((g0, g2), (g1, g3)):
        for i in range(4):
            s.append(Word(f"csel {own[i]}, {other[i]}, {own[i]}, cs"))
    # a = x + z -> g2, b = x - z -> g3.
    s += s_add(g2, g0, g1, g4[0])
    s += s_sub(g3, g0, g1, g4[0])
    # aa = a^2 -> g0 (temporaries g1, g4, g5); bb = b^2 -> g1 (g2, g4, g5).
    s += s_square(g0, g2, g1 + g4 + g5)
    s += s_square(g1, g3, g2 + g4 + g5)
    # e = aa - bb -> g2; t = 121666 * e + bb -> g3. The step's longest
    # chain runs through e, t and z2', so they stay in registers; aa and bb
    # wait in the frame for x2'.
    s += s_sub(g2, g0, g1, g4[0])
    s += st4(g0, AA) + st4(g1, BB)
    s += s_mul121666_add(g3, g2, g1, g4 + g5)
    # z2' = e * t -> g0.
    s += s_mul(g0, g2, g3, g1 + g4 + g5[:2])
    s += st4(g0, Z2)
    # x2' = aa * bb -> g1 (aa -> g2, bb -> g3).
    s += ld4(g2, AA) + ld4(g3, BB)
    s += s_mul(g1, g2, g3, g0 + g4 + g5[:2])
    s += st4(g1, X2)
    # a = x2' + z2' and b = x2' - z2' + 2p as limb pairs for the next
    # vector product: as they are with limb 0 repeated at the end, and with
    # the odd limbs doubled.
    s += ld4(g0, Z2)
    xw, zw = g1, g0
    lx, lz, tx, tz = g2
    b0, bo, be, t = g3
    s += [
        f"ldr {b0}, [x0, #{OFF['BIAS']}]",
        f"ldr {bo}, [x0, #{OFF['BIAS'] + 8}]",
        f"ldr {be}, [x0, #{OFF['BIAS_E']}]",
        f"lsr {tx}, {xw[3]}, #63",
        f"lsr {tz}, {zw[3]}, #63",
    ]
    ab_write = None
    for i in range(10):
        bias = (b0, bo, be)[klass(i)]
        s += s_limb(lx, xw, i, tx) + s_limb(lz, zw, i, tz)
        s += [
            f"sub {t}, {bias}, {lz}",
            f"add {lz}, {lx}, {lz}",
            f"add {t}, {t}, {lx}",
            f"orr {lz}, {lz}, {t}, lsl #32",
        ]
        if ab_write is None:
            ab_write = len(s)
        s.append(f"str {lz}, [x0, #{ABS + 8 * i}]")
        if i == 0:
            s.append(f"str {lz}, [x0, #{ABS + 80}]")
        if i % 2:
            s.append(f"add {lz}, {lz}, {lz}")
        s.append(f"str {lz}, [x0, #{ABD + 8 * i}]")
    return s, wp_read_end, ab_write


# --------------------------------------------------------- vector stream ----
# Four operand groups of five registers, the ten 64-bit column accumulators
# and two scratch registers.
VA = [f"v{i}" for i in range(5)]
VB = [f"v{i}" for i in range(5, 10)]
VC = [f"v{i}" for i in range(10, 15)]
VD = [f"v{i}" for i in range(15, 20)]
H = [f"v{i}" for i in range(20, 30)]
T0, T1 = "v30", "v31"

# The order of the columns and of the carry links between them (`("link",
# a)` carries limb `a` into limb `a + 1`). A link takes four cycles and a
# short product's columns come faster than that, so the carries run as two
# chains at once, 2 -> ... -> 7 and 7 -> ... -> 2, each started as soon as its
# first two columns are done; the columns alternate between them. Each
# chain ends by carrying into the limb the other started from, which the
# three final links carry on: all even limbs end below 2^26 and the odd
# limbs below 2^25, but for 3 and 9, which may slightly exceed it (`prove`
# bounds them, as the next step's inputs too).
SCHEDULE = [
    ("col", 2),
    ("col", 3),
    ("link", 2),
    ("col", 7),
    ("col", 8),
    ("link", 7),
    ("col", 4),
    ("link", 3),
    ("col", 9),
    ("link", 8),
    ("col", 5),
    ("link", 4),
    ("col", 0),
    ("link", 9),
    ("col", 6),
    ("link", 5),
    ("link", 6),
    ("col", 1),
    ("link", 0),
    ("link", 1),
    ("link", 7),
    ("link", 8),
    ("link", 2),
]
# Accumulators of the two columns that follow the link out of limb 9, free
# to be its scratch registers.
SCRATCH9 = (6, 1)


def d(v):
    return "d" + v[1:]


def q(v):
    return "q" + v[1:]


def ldq(v, name):
    return f"ldr {q(v)}, [x0, #{OFF[name]}]"


def half(i):
    """Operand suffix and instruction suffix for limb `i`'s half of a
    register."""
    return ("4s", "2") if i % 2 else ("2s", "")


class Column:
    """Accumulates one column's products into `H[k]`."""

    def __init__(self, k):
        self.acc, self.first, self.out = H[k], True, []

    def add(self, x, y, i):
        """`acc += x * y` in the half of both registers that holds limb `i`."""
        shape, hi = half(i)
        op = "umull" if self.first else "umlal"
        self.out.append(f"{op}{hi} {self.acc}.2d, {x}.{shape}, {y}.{shape}")
        self.first = False


def v_mix(regs, mask, k_first, k_rest, tmp):
    """`x += (rev(x) ^ mask) + k` on every limb pair of `regs`."""
    m, k0, k1, t = tmp
    v = [ldq(m, mask), ldq(k0, k_first), ldq(k1, k_rest)]
    for n, x in enumerate(regs):
        # (x + k) is formed beside (rev(x) ^ mask): three levels deep.
        v += [
            f"rev64 {t}.4s, {x}.4s",
            f"add {x}.4s, {x}.4s, {k1 if n else k0}.4s",
            f"eor {t}.16b, {t}.16b, {m}.16b",
            Wraps(f"add {x}.4s, {x}.4s, {t}.4s"),
        ]
    return v


def v_link(a, m26, m25):
    """Carries limb `a` into the next limb and masks it."""
    b = (a + 1) % 10
    mask = (m26, m25)[a % 2]
    if a != 9:
        return [
            f"usra {H[b]}.2d, {H[a]}.2d, #{bits(a)}",
            f"and {H[a]}.16b, {H[a]}.16b, {mask}.16b",
        ]
    # 2^255 = 19: limb 9's carry counts 19 times in limb 0. The scratch
    # registers are accumulators of columns that have not started yet.
    t, u = H[SCRATCH9[0]], H[SCRATCH9[1]]
    return [
        f"ushr {t}.2d, {H[9]}.2d, #25",
        f"and {H[9]}.16b, {H[9]}.16b, {mask}.16b",
        f"shl {u}.2d, {t}.2d, #1",
        f"add {H[0]}.2d, {H[0]}.2d, {t}.2d",
        f"shl {t}.2d, {t}.2d, #4",
        f"add {H[0]}.2d, {H[0]}.2d, {u}.2d",
        f"add {H[0]}.2d, {H[0]}.2d, {t}.2d",
    ]


def v_columns(column, m26, m25, after=None):
    """The ten columns and their carries in `SCHEDULE` order: `column(k)` is
    column `k`'s instructions, `after(k)` what follows them before any
    carry."""
    v, done = [], set()
    if after is None:
        # Independent paired-product columns use disjoint accumulators.
        # Issue one term per live column before the next dependent term.
        # Split at the top carry: it borrows two as-yet unused accumulators.
        seam = SCHEDULE.index(("link", 9)) + 1
        for group in (SCHEDULE[:seam], SCHEDULE[seam:]):
            products = [column(k) for kind, k in group if kind == "col"]
            for row in zip_longest(*products):
                v.extend(ins for ins in row if ins is not None)
            done.update(k for kind, k in group if kind == "col")
            for kind, k in group:
                if kind == "link":
                    assert k in done and (k + 1) % 10 in done
                    assert k != 9 or not done.intersection(SCRATCH9)
                    v += v_link(k, m26, m25)
        assert len(done) == 10
        return v
    for kind, n in SCHEDULE:
        if kind == "col":
            v += column(n) + after(n)
            done.add(n)
        else:
            assert n in done and (n + 1) % 10 in done
            if n == 9:
                assert not done & set(SCRATCH9)
            v += v_link(n, m26, m25)
    assert len(done) == 10
    return v


def v_pair_mul(fd, fs, g, g19):
    """`H = f * g` on both elements. `fd` holds `f` with its odd limbs
    doubled (`[f_2q | 2 f_2q+1]`), `fs` holds `[f_2q+1 | f_2q+2]`, `g` and
    `g19` hold `[g_2q | g_2q+1]` and 19 times it. Limb `i` of `f` meets limb
    `j` of `g` in the same half of both registers: `fd` when `i` and `j`
    have the same parity (two odd limbs count twice), `fs` otherwise."""

    def column(k):
        c = Column(k)
        for i in range(10):
            j = (k - i) % 10
            other = (g19 if i > k else g)[j // 2]
            if i % 2 == j % 2:
                c.add(fd[i // 2], other, i)
            elif i % 2:
                c.add(fs[i // 2], other, j)
            else:
                c.add(fs[(i // 2 - 1) % 5], other, j)
        return c.out

    return column


def v_pair_square(f, f2, fs2, n19, n38):
    """`H = f^2` on both elements. `f` holds `[f_2q | f_2q+1]`, `f2` twice
    it, `fs2` holds `[2 f_2q+1 | 2 f_2q+2]`, `n19[q]` 19 times `f[q]` and
    `n38[q]` 38 times its odd limb (for the limbs that wrap). Each cross
    product is taken once with one factor doubled; two odd limbs count
    twice more."""

    def column(k):
        c = Column(k)
        for i in range(10):
            for j in range(i, 10):
                if (i + j) % 10 != k:
                    continue
                wrap = i + j >= 10
                if i == j:
                    left = (f2 if i % 2 else f)[i // 2]
                    right = (n19 if wrap else f)[j // 2]
                elif i % 2 == j % 2:
                    left = f2[i // 2]
                    if i % 2:
                        right = (n38 if wrap else f2)[j // 2]
                    else:
                        right = (n19 if wrap else f)[j // 2]
                else:
                    # 2 f_i in the half that holds limb j.
                    left = fs2[i // 2] if i % 2 else fs2[(i // 2 - 1) % 5]
                    right = (n19 if wrap else f)[j // 2]
                c.add(left, right, j)
        return c.out

    return column


def v_row_mul(u, row):
    """`H[k] = [sum of lane 0 products, sum of lane 1 products]` of one
    element `f` by the constant whose multiples are in the frame's table:
    `u` holds `f`'s limbs four to a register (`[f_4n, f_4n+1 | f_4n+2,
    f_4n+3]`, the last one `[f_8, f_9 | ...]`), `row` are three scratch
    registers for the table row."""

    def column(k):
        base = TB + 48 * k
        return [
            f"ldr {q(row[0])}, [x0, #{base}]",
            f"ldr {q(row[1])}, [x0, #{base + 16}]",
            f"ldr {d(row[2])}, [x0, #{base + 32}]",
            f"umull {H[k]}.2d, {u[0]}.2s, {row[0]}.2s",
            f"umlal2 {H[k]}.2d, {u[0]}.4s, {row[0]}.4s",
            f"umlal {H[k]}.2d, {u[1]}.2s, {row[1]}.2s",
            f"umlal2 {H[k]}.2d, {u[1]}.4s, {row[1]}.4s",
            f"umlal {H[k]}.2d, {u[2]}.2s, {row[2]}.2s",
        ]

    return column


def v_pack(regs):
    """`regs[q] = [h_2q | h_2q+1]` from the carried columns."""
    return [f"uzp1 {regs[n]}.4s, {H[2 * n]}.4s, {H[2 * n + 1]}.4s" for n in range(5)]


def v_store51(lane):
    """Writes element 0 of the carried columns to the frame as radix-2^51
    words of element `lane` of `(x3, z3)`."""
    v = []
    for m in range(5):
        v += [
            f"sli {H[2 * m]}.2d, {H[2 * m + 1]}.2d, #26",
            f"str {d(H[2 * m])}, [x0, #{WP + 16 * m + 8 * lane}]",
        ]
    return v


def vector_stream():
    """The differential-addition half of the step. Returns `(instructions,
    index after the last read of ABD/ABS, index of the first write of
    WP)`."""
    v = [f"ldr {q(VC[n])}, [x0, #{W + 16 * n}]" for n in range(5)]
    # VC = [x3 - z3 + 2p, x3 + z3] = [d, c]; VD = 19 times it.
    v += v_mix(VC, "DC_M", "DC_K0", "DC_K", [T0, T1, H[0], H[1]])
    v.append(ldq(T0, "C19"))
    v += [f"mul {VD[n]}.4s, {VC[n]}.4s, {T0}.4s" for n in range(5)]
    # H = [a * d, b * c], with (a, b) from the scalar half.
    v += [f"ldr {q(VA[n])}, [x0, #{ABD + 16 * n}]" for n in range(5)]
    v += [f"ldr {q(VB[n])}, [x0, #{ABS + 16 * n + 8}]" for n in range(5)]
    ab_read_end = len(v)
    v += [ldq(T0, "M26"), ldq(T1, "M25")]
    v += v_columns(v_pair_mul(VA, VB, VC, VD), T0, T1)
    # VA = [da + cb, cb - da + 2p].
    v += v_pack(VA)
    v += v_mix(VA, "S_M", "S_K0", "S_K", [T0, T1, VB[0], VB[1]])
    # H = [(da + cb)^2, (da - cb)^2] = [x3', (da - cb)^2].
    v += [f"shl {VB[n]}.4s, {VA[n]}.4s, #1" for n in range(5)]
    v += [f"ext {VC[n]}.16b, {VB[n]}.16b, {VB[(n + 1) % 5]}.16b, #8" for n in range(5)]
    v += [ldq(T0, "C19"), ldq(T1, "C38H")]
    n19 = [None, None] + VD[2:]
    n38 = [None, None, None] + VD[:2]
    v += [f"mul {n19[n]}.4s, {VA[n]}.4s, {T0}.4s" for n in (2, 3, 4)]
    v += [f"mul {n38[n]}.4s, {VA[n]}.4s, {T1}.4s" for n in (3, 4)]
    v += [ldq(T0, "M26"), ldq(T1, "M25")]
    v += v_columns(v_pair_square(VA, VB, VC, n19, n38), T0, T1)
    # VB = the limb pairs [x3', (da - cb)^2]; VC = the second element's limbs
    # four to a register; x3' goes to the scalar half.
    v += v_pack(VB)
    wp_write = len(v)
    v += v_store51(0)
    v += [
        f"uzp2 {VC[0]}.4s, {VB[0]}.4s, {VB[1]}.4s",
        f"uzp2 {VC[1]}.4s, {VB[2]}.4s, {VB[3]}.4s",
        f"uzp2 {VC[2]}.4s, {VB[4]}.4s, {VB[4]}.4s",
    ]
    # H = [z3', 0] = x1 * (da - cb)^2: the two lanes' sums added.
    v += v_columns(
        v_row_mul(VC, VD),
        T0,
        T1,
        after=lambda k: [f"addp {d(H[k])}, {H[k]}.2d"],
    )
    # The limb pairs [x3', z3'] for the next step, and z3' for the scalar
    # half.
    v += [f"uzp1 {VA[n]}.4s, {H[2 * n]}.4s, {H[2 * n + 1]}.4s" for n in range(5)]
    v += [f"trn1 {VA[n]}.4s, {VB[n]}.4s, {VA[n]}.4s" for n in range(5)]
    v += [f"str {q(VA[n])}, [x0, #{W + 16 * n}]" for n in range(5)]
    v += v_store51(1)
    return v, ab_read_end, wp_write


def merge(a, b):
    """Merges two instruction streams in proportion to their lengths.
    Returns the merged list and each stream's positions in it."""
    out, pa, pb = [], [], []
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        if ib >= len(b) or (ia < len(a) and ia * len(b) <= ib * len(a)):
            pa.append(len(out))
            out.append(a[ia])
            ia += 1
        else:
            pb.append(len(out))
            out.append(b[ib])
            ib += 1
    return out, pa, pb


def parse(ins):
    """`(mnemonic, operands)` of an instruction."""
    op, rest = ins.split(" ", 1)
    return op, [o.strip() for o in re.split(r",\s*(?![^\[]*\])", rest)]


def check_frame(program):
    """Every memory access is a load or store at `x0` plus an encodable
    immediate offset, without writeback, and lies wholly within one of the
    frame's `REGIONS`."""
    for ins in program:
        op, ops = parse(ins)
        if op not in ("ldr", "str", "ldp", "stp"):
            assert "[" not in ins, ins
            continue
        m = re.fullmatch(r"\[x0, #(\d+)\]", ops[-1])
        assert m and "[" not in "".join(ops[:-1]), ins
        off = int(m.group(1))
        size = {"x": 8, "d": 8, "q": 16}[ops[0][0]]
        if op in ("ldp", "stp"):
            assert len(ops) == 3 and ops[0][0] == ops[1][0] == "x", ins
            # A signed 7-bit offset in units of the register size.
            assert off % size == 0 and off <= 63 * size, ins
            size *= 2
        else:
            assert len(ops) == 2, ins
            # An unsigned 12-bit offset in units of the access size.
            assert off % size == 0 and off <= 4095 * size, ins
        assert any(a <= off and off + size <= a + n for _, a, n in REGIONS), ins


# The registers the step may name: not `x18` (the platform register),
# `x19` (reserved by LLVM), `x29`/`x30` (frame pointer, link register) or
# the stack pointer.
GPRS = {f"x{i}" for i in range(29)} - {"x18", "x19"}


def clobbers(program):
    """The registers the step writes, `x` and `v` names in order, checking
    that it names no others than `GPRS` and the vector registers and writes
    neither `x0` (the frame) nor `x1` (the mask)."""
    out = set()
    for ins in program:
        op, ops = parse(ins)
        for kind, n in re.findall(r"\b([xwvqdsbh])(\d+)\b", ins):
            assert f"x{n}" in GPRS if kind in "xw" else int(n) < 32, ins
        if op in ("str", "stp"):
            continue
        for reg in ops[: 2 if op == "ldp" else 1]:
            out.add(reg[0].replace("q", "v").replace("d", "v") + reg[1:].split(".")[0])
    assert not out & {"x0", "x1"} and all(r[0] in "xv" for r in out), out
    return sorted(out, key=lambda r: (r[0] != "x", int(r[1:])))


def step():
    s, wp_read_end, ab_write = scalar_stream()
    v, ab_read_end, wp_write = vector_stream()
    out, ps, pv = merge(s, v)
    # Each half reads the other's previous output before the other half
    # overwrites it in this step.
    assert ps[wp_read_end - 1] < pv[wp_write], "scalar reads WP after the vector half wrote it"
    assert pv[ab_read_end - 1] < ps[ab_write], "vector reads AB after the scalar half wrote it"
    check_frame(out)
    clobbers(out)
    return out


# ------------------------------------------------------------- simulator ----
class Machine:
    """Executes the generated instructions on integers. A vector lane result
    that does not fit its lane raises, except where the instruction
    `Wraps`."""

    def __init__(self, frame):
        self.x = {f"x{i}": 0 for i in range(31)}
        self.x["xzr"] = 0
        self.v = {f"v{i}": 0 for i in range(32)}  # 128-bit integers
        self.mem = bytearray(frame)
        self.c = 0
        self.wraps = False

    def rd(self, off, n):
        assert off + n <= len(self.mem)
        return int.from_bytes(self.mem[off : off + n], "little")

    def wr(self, off, n, val):
        assert off + n <= len(self.mem)
        self.mem[off : off + n] = val.to_bytes(n, "little")

    @staticmethod
    def lanes(val, width, count):
        return [(val >> (width * i)) & ((1 << width) - 1) for i in range(count)]

    @staticmethod
    def join(vals, width):
        out = 0
        for i, val in enumerate(vals):
            assert 0 <= val < (1 << width), f"lane overflow: {val:#x} in {width} bits"
            out |= val << (width * i)
        return out

    def vreg(self, operand):
        """`(register, lane width, lane count)` of `v3.2s`-style operands."""
        name, shape = operand.split(".")
        count, kind = int(shape[:-1]), shape[-1]
        return name, {"b": 8, "s": 32, "d": 64}[kind], count

    def vget(self, operand):
        name, width, count = self.vreg(operand)
        return self.lanes(self.v[name], width, count)

    def vset(self, operand, vals):
        name, width, _ = self.vreg(operand)
        self.v[name] = self.join(vals, width)

    def shifted(self, ops):
        """Value of a `reg[, lsl #n]` operand tail."""
        val = self.x[ops[0]]
        if len(ops) > 1:
            kind, amount = ops[1].split(" #")
            assert kind == "lsl"
            val = (val << int(amount)) & M64
        return val

    def run(self, program):
        for ins in program:
            op, ops = parse(ins)
            self.wraps = isinstance(ins, Wraps)
            getattr(self, "op_" + op)(ops)
            self.x["xzr"] = 0

    @staticmethod
    def imm(text):
        return int(text.lstrip("#"), 0)

    @staticmethod
    def addr(text):
        m = re.fullmatch(r"\[x0, #(\d+)\]", text)
        assert m, text
        return int(m.group(1))

    # Scalar instructions.
    def op_mov(self, o):
        self.x[o[0]] = self.imm(o[1])

    def op_movk(self, o):
        shift = int(o[2].split("#")[1])
        self.x[o[0]] = (self.x[o[0]] & ~(0xFFFF << shift) & M64) | (self.imm(o[1]) << shift)

    def op_mul(self, o):
        if "." in o[0]:
            a, b = self.vget(o[1]), self.vget(o[2])
            # A wrapping 32-bit product would be a wrong limb.
            self.vset(o[0], [x * y for x, y in zip(a, b)])
        else:
            self.x[o[0]] = (self.x[o[1]] * self.x[o[2]]) & M64

    def op_umulh(self, o):
        self.x[o[0]] = (self.x[o[1]] * self.x[o[2]]) >> 64

    def addc(self, o, carry, flags, sub=False):
        a = self.x[o[1]]
        b = self.imm(o[2]) if o[2].startswith("#") else self.shifted(o[2:])
        if sub:
            b = ~b & M64
        total = a + b + carry
        self.x[o[0]] = total & M64
        if flags:
            self.c = total >> 64

    def op_add(self, o):
        if "." in o[0]:
            total = [x + y for x, y in zip(self.vget(o[1]), self.vget(o[2]))]
            if self.wraps:
                total = [t & M32 for t in total]
            self.vset(o[0], total)
        else:
            self.addc(o, 0, False)

    def op_adds(self, o):
        self.addc(o, 0, True)

    def op_adcs(self, o):
        self.addc(o, self.c, True)

    def op_adc(self, o):
        self.addc(o, self.c, False)

    def op_sub(self, o):
        self.addc(o, 1, False, sub=True)

    def op_subs(self, o):
        self.addc(o, 1, True, sub=True)

    def op_sbcs(self, o):
        self.addc(o, self.c, True, sub=True)

    def op_csel(self, o):
        take = self.c if o[3] == "cs" else 1 - self.c
        self.x[o[0]] = self.x[o[1]] if take else self.x[o[2]]

    def op_and(self, o):
        if "." in o[0]:
            name = o[0].split(".")[0]
            self.v[name] = self.v[o[1].split(".")[0]] & self.v[o[2].split(".")[0]]
        else:
            b = self.imm(o[2]) if o[2].startswith("#") else self.x[o[2]]
            self.x[o[0]] = self.x[o[1]] & b

    def op_eor(self, o):
        if "." in o[0]:
            _, width, count = self.vreg(o[0])
            mask = (1 << (width * count)) - 1
            self.v[o[0].split(".")[0]] = (
                self.v[o[1].split(".")[0]] ^ self.v[o[2].split(".")[0]]
            ) & mask
        else:
            self.x[o[0]] = self.x[o[1]] ^ self.x[o[2]]

    def op_orr(self, o):
        self.x[o[0]] = self.x[o[1]] | self.shifted(o[2:])

    def op_lsl(self, o):
        self.x[o[0]] = (self.x[o[1]] << self.imm(o[2])) & M64

    def op_lsr(self, o):
        self.x[o[0]] = self.x[o[1]] >> self.imm(o[2])

    def op_ubfx(self, o):
        self.x[o[0]] = (self.x[o[1]] >> self.imm(o[2])) & ((1 << self.imm(o[3])) - 1)

    def op_extr(self, o):
        both = (self.x[o[1]] << 64) | self.x[o[2]]
        self.x[o[0]] = (both >> self.imm(o[3])) & M64

    def op_ldr(self, o):
        off = self.addr(o[1])
        if o[0][0] == "x":
            self.x[o[0]] = self.rd(off, 8)
        elif o[0][0] == "d":
            self.v["v" + o[0][1:]] = self.rd(off, 8)
        else:
            assert o[0][0] == "q"
            self.v["v" + o[0][1:]] = self.rd(off, 16)

    def op_str(self, o):
        off = self.addr(o[1])
        if o[0][0] == "x":
            self.wr(off, 8, self.x[o[0]])
        elif o[0][0] == "d":
            self.wr(off, 8, self.v["v" + o[0][1:]] & M64)
        else:
            assert o[0][0] == "q"
            self.wr(off, 16, self.v["v" + o[0][1:]])

    def op_ldp(self, o):
        off = self.addr(o[2])
        self.x[o[0]], self.x[o[1]] = self.rd(off, 8), self.rd(off + 8, 8)

    def op_stp(self, o):
        off = self.addr(o[2])
        self.wr(off, 8, self.x[o[0]])
        self.wr(off + 8, 8, self.x[o[1]])

    # Vector instructions.
    def op_rev64(self, o):
        vals = self.vget(o[1])
        self.vset(o[0], [vals[i ^ 1] for i in range(len(vals))])

    def op_umull(self, o):
        self.vset(o[0], [x * y for x, y in zip(self.vget(o[1]), self.vget(o[2]))])

    def op_umlal(self, o):
        acc = self.vget(o[0])
        self.vset(o[0], [h + x * y for h, x, y in zip(acc, self.vget(o[1]), self.vget(o[2]))])

    def op_umull2(self, o):
        self.vset(o[0], [x * y for x, y in zip(self.vget(o[1])[2:], self.vget(o[2])[2:])])

    def op_umlal2(self, o):
        acc = self.vget(o[0])
        pairs = zip(acc, self.vget(o[1])[2:], self.vget(o[2])[2:])
        self.vset(o[0], [h + x * y for h, x, y in pairs])

    def op_uzp1(self, o):
        both = self.vget(o[1]) + self.vget(o[2])
        self.vset(o[0], both[0::2])

    def op_uzp2(self, o):
        both = self.vget(o[1]) + self.vget(o[2])
        self.vset(o[0], both[1::2])

    def op_trn1(self, o):
        a, b = self.vget(o[1]), self.vget(o[2])
        self.vset(o[0], [(a, b)[i % 2][i - i % 2] for i in range(len(a))])

    def op_ext(self, o):
        n = self.imm(o[3])
        both = self.vget(o[1]) + self.vget(o[2])
        self.vset(o[0], both[n : n + 16])

    def op_addp(self, o):
        self.v["v" + o[0][1:]] = self.join([sum(self.vget(o[1]))], 64)

    def op_shl(self, o):
        self.vset(o[0], [x << self.imm(o[2]) for x in self.vget(o[1])])

    def op_ushr(self, o):
        self.vset(o[0], [x >> self.imm(o[2]) for x in self.vget(o[1])])

    def op_usra(self, o):
        acc = self.vget(o[0])
        self.vset(o[0], [h + (x >> self.imm(o[2])) for h, x in zip(acc, self.vget(o[1]))])

    def op_sli(self, o):
        n = self.imm(o[2])
        dst = self.vget(o[0])
        assert all(x < (1 << n) for x in dst), "sli would overwrite kept bits"
        self.vset(o[0], [x | (y << n) for x, y in zip(dst, self.vget(o[1]))])


def limbs_of(value):
    """Radix-2^25.5 limbs of a value below 2^255."""
    out, shift = [], 0
    for i in range(10):
        out.append((value >> shift) & ((1 << bits(i)) - 1))
        shift += bits(i)
    return out


def pair(a, b):
    return (a | (b << 32)).to_bytes(8, "little")


def table(lx1):
    """The frame's table of `x1`'s limb multiples: row `k` holds, for the
    limb pairs `(2m, 2m + 1)` of the other factor, the two limbs of `x1`
    they meet in column `k`, scaled by 19 where the product wraps and by 2
    where both limbs are odd."""
    rows = []
    for k in range(10):
        row = []
        for m in range(5):
            for i in (2 * m, 2 * m + 1):
                j = (k - i) % 10
                row.append(lx1[j] * (19 if i > k else 1) * (2 if i % 2 and j % 2 else 1))
        rows.append(row)
    return rows


def ab_words(x2, z2):
    """The `(a, b)` limb pairs of `(x2, z2)`, each below 2^256, as the scalar
    half computes them."""
    lx2 = limbs_of(x2 & ((1 << 255) - 1))
    lz2 = limbs_of(z2 & ((1 << 255) - 1))
    lx2[0] += 19 * (x2 >> 255)
    lz2[0] += 19 * (z2 >> 255)
    return [(lx2[i] + lz2[i]) | ((lx2[i] + TWO_P[klass(i)] - lz2[i]) << 32) for i in range(10)]


def init_frame(x1, x2, z2, x3, z3):
    """The frame before a step, as the Rust setup builds it, for arbitrary
    state: `x2`, `z2` below 2^256; `x1`, `x3`, `z3` below 2^255."""
    f = bytearray(FRAME_BYTES)

    def put(off, n, val):
        f[off : off + n] = val.to_bytes(n, "little")

    put(X2, 32, x2)
    put(Z2, 32, z2)
    lx3, lz3, lx1 = limbs_of(x3), limbs_of(z3), limbs_of(x1)
    for m in range(5):
        for lane, l in ((0, lx3), (1, lz3)):
            put(WP + 16 * m + 8 * lane, 8, l[2 * m] | (l[2 * m + 1] << 26))
    for i, word in enumerate(ab_words(x2, z2)):
        put(W + 8 * i, 8, lx3[i] | (lz3[i] << 32))
        put(ABS + 8 * i, 8, word)
        put(ABD + 8 * i, 8, word * (2 if i % 2 else 1))
        if i == 0:
            put(ABS + 80, 8, word)
    for k, row in enumerate(table(lx1)):
        for n, val in enumerate(row):
            put(TB + 48 * k + 4 * n, 4, val)
    for name, val in CONSTANTS.items():
        put(OFF[name], 16, val)
    return f


def read_state(mem):
    """`(x2, z2, x3, z3)` as integers from a frame."""
    x2 = int.from_bytes(mem[X2 : X2 + 32], "little")
    z2 = int.from_bytes(mem[Z2 : Z2 + 32], "little")
    x3 = z3 = 0
    for m in range(5):
        x3 += int.from_bytes(mem[WP + 16 * m : WP + 16 * m + 8], "little") << (51 * m)
        z3 += int.from_bytes(mem[WP + 16 * m + 8 : WP + 16 * m + 16], "little") << (51 * m)
    return x2, z2, x3, z3


def reference_step(x1, x2, z2, x3, z3, swap):
    if swap:
        dx, dz = x3, z3
    else:
        dx, dz = x2, z2
    a, b = (dx + dz) % P, (dx - dz) % P
    aa, bb = a * a % P, b * b % P
    e = (aa - bb) % P
    nx2, nz2 = aa * bb % P, e * (bb + 121666 * e) % P
    # The differential addition is symmetric in the two points.
    a, b, c, dd = (x2 + z2) % P, (x2 - z2) % P, (x3 + z3) % P, (x3 - z3) % P
    da, cb = dd * a % P, c * b % P
    nx3, nz3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
    return nx2, nz2, nx3, nz3


# ---------------------------------------------------------------- bounds ----
class Val:
    """The bounds of a register or frame word: lanes of `width` bits (lane
    `n` the bits from `width * n`), lane `n` within the closed interval
    `lanes[n]`. Making one checks that every lane fits its width."""

    def __init__(self, width, lanes):
        self.width, self.lanes = width, tuple(lanes)
        for lo, hi in self.lanes:
            assert 0 <= lo <= hi < 1 << width, f"[{lo:#x}, {hi:#x}] in {width} bits"

    def __eq__(self, other):
        return (self.width, self.lanes) == (other.width, other.lanes)

    @staticmethod
    def exact(val):
        """A 64-bit constant as two 32-bit lanes."""
        return Val(32, [(x, x) for x in Machine.lanes(val, 32, 2)])

    def view(self, width):
        """The same bits as lanes of `width` bits. Merging lanes is exact;
        splitting one is too unless its interval spans a multiple of the
        narrower lane's range, where that lane may take any value."""
        n = self.width
        if width >= n:
            k = width // n
            groups = [self.lanes[i : i + k] for i in range(0, len(self.lanes), k)]
            return Val(
                width,
                [
                    tuple(sum(lane[e] << (n * i) for i, lane in enumerate(g)) for e in (0, 1))
                    for g in groups
                ],
            )
        return Val(
            width,
            [
                mod_range(lo >> (width * s), hi >> (width * s), width)
                for lo, hi in self.lanes
                for s in range(n // width)
            ],
        )


TOP64 = Val(64, [(0, M64)])
TOP128 = Val(64, [(0, M64)] * 2)


def mod_range(lo, hi, width):
    """Bounds of `x mod 2^width` for `x` in `[lo, hi]`."""
    m = (1 << width) - 1
    return (lo & m, hi & m) if lo >> width == hi >> width else (0, m)


def and_range(x, y):
    """Bounds of `x & y`: `x`'s where `y` is a constant low mask that covers
    them, else at most the smaller upper bound."""
    if y[0] == y[1] and y[1] & (y[1] + 1) == 0 and x[1] <= y[1]:
        return x
    return (0, min(x[1], y[1]))


def concat(vals):
    """The value whose lanes are `vals`' in order."""
    w = min(v.width for v in vals)
    return Val(w, [lane for v in vals for lane in v.view(w).lanes])


def split64(val):
    """`val`'s 64-bit words."""
    v = val.view(64) if val.width > 64 else val
    k = 64 // v.width
    return [Val(v.width, v.lanes[i : i + k]) for i in range(0, len(v.lanes), k)]


def join(a, b):
    """Bounds covering both `a` and `b`, at the wider lane width (merging
    lanes is exact)."""
    w = max(a.width, b.width)
    return Val(
        w, [(min(x[0], y[0]), max(x[1], y[1])) for x, y in zip(a.view(w).lanes, b.view(w).lanes)]
    )


def vname(operand):
    """The `v` register of a `v3.4s`, `q3` or `d3` operand."""
    return "v" + operand.split(".")[0][1:]


# `(lane width, lane count)` of the vector operand shapes.
SHAPES = {"2s": (32, 2), "4s": (32, 4), "2d": (64, 2)}


class Bounds:
    """Runs the step on `Val`s, from a frame of them. Every result of an
    instruction other than a `Word` is checked to fit its lanes (where the
    instruction `Wraps`, a lane wraps once over its whole interval or not
    at all), so a run proves the limb bounds for every frame within the
    one it starts from. A `Word` may write any value to its register."""

    def __init__(self, mem):
        self.x = {f"x{i}": TOP64 for i in range(31)}
        self.x["xzr"] = Val.exact(0)
        self.v = {f"v{i}": TOP128 for i in range(32)}
        self.mem = dict(mem)
        self.wraps = False

    def run(self, program):
        for ins in program:
            op, o = parse(ins)
            try:
                if isinstance(ins, Word):
                    assert o[0] in self.x and op not in ("str", "stp")
                    self.x[o[0]] = TOP64
                else:
                    self.wraps = isinstance(ins, Wraps)
                    getattr(self, "op_" + op)(o)
            except AssertionError as e:
                raise AssertionError(f"{ins}: {e}") from e
        return self.mem

    def vin(self, operand):
        """`(lane bounds, lane width)` of a `v3.4s`-style operand."""
        width, count = SHAPES[operand.split(".")[1]]
        return self.v[vname(operand)].view(width).lanes[:count], width

    def vout(self, operand, width, lanes):
        assert len(lanes) * width == 128
        self.v[vname(operand)] = Val(width, lanes)

    def load(self, off, words):
        return concat([self.mem[off + 8 * n] for n in range(words)])

    def store(self, off, val):
        for n, word in enumerate(split64(val)):
            self.mem[off + 8 * n] = word

    def word(self, reg):
        """The interval of a general-purpose register's 64 bits."""
        return self.x[reg].view(64).lanes[0]

    # Memory.
    def op_ldr(self, o):
        off, r = Machine.addr(o[1]), o[0]
        if r[0] == "x":
            self.x[r] = self.load(off, 1)
        elif r[0] == "d":
            self.v[vname(r)] = concat([self.load(off, 1), Val.exact(0)])
        else:
            self.v[vname(r)] = self.load(off, 2)

    def op_str(self, o):
        off, r = Machine.addr(o[1]), o[0]
        if r[0] == "x":
            self.store(off, self.x[r])
        else:
            val = self.v[vname(r)]
            self.store(off, val if r[0] == "q" else split64(val)[0])

    def op_ldp(self, o):
        off = Machine.addr(o[2])
        self.x[o[0]], self.x[o[1]] = self.load(off, 1), self.load(off + 8, 1)

    def op_stp(self, o):
        off = Machine.addr(o[2])
        self.store(off, self.x[o[0]])
        self.store(off + 8, self.x[o[1]])

    # Scalar instructions: limb extraction and packing.
    def op_mov(self, o):
        self.x[o[0]] = Val.exact(Machine.imm(o[1]))

    def op_lsr(self, o):
        n, (lo, hi) = Machine.imm(o[2]), self.word(o[1])
        self.x[o[0]] = Val(64, [(lo >> n, hi >> n)])

    def op_ubfx(self, o):
        n, (lo, hi) = Machine.imm(o[2]), self.word(o[1])
        mask = (1 << Machine.imm(o[3])) - 1
        self.x[o[0]] = Val(64, [and_range((lo >> n, hi >> n), (mask, mask))])

    def op_extr(self, o):
        n, (alo, ahi), (blo, bhi) = Machine.imm(o[3]), self.word(o[1]), self.word(o[2])
        lo, hi = ((alo << 64) + blo) >> n, ((ahi << 64) + bhi) >> n
        self.x[o[0]] = Val(64, [mod_range(lo, hi, 64)])

    def shifted(self, ops):
        """Bounds of a `reg[, lsl #n]` operand tail; no bit may shift out."""
        if len(ops) == 1:
            return self.x[ops[0]]
        assert ops[1].startswith("lsl #")
        n, (lo, hi) = int(ops[1][5:]), self.word(ops[0])
        return Val(64, [(lo << n, hi << n)])

    def op_add(self, o):
        if "." in o[0]:
            self.vadd(o)
            return
        a, b = self.x[o[1]], self.shifted(o[2:])
        # Lane by lane where no lane carries, else as one word; it must not
        # wrap.
        for w in sorted({min(a.width, b.width), 64}):
            lanes = [(p + r, q + s) for (p, q), (r, s) in zip(a.view(w).lanes, b.view(w).lanes)]
            if all(hi < 1 << w for _, hi in lanes):
                self.x[o[0]] = Val(w, lanes)
                return
        raise AssertionError("64-bit addition may wrap")

    def op_sub(self, o):
        (alo, ahi), (blo, bhi) = self.word(o[1]), self.word(o[2])
        self.x[o[0]] = Val(64, [(alo - bhi, ahi - blo)])

    def op_orr(self, o):
        # Only `lo | hi << 32` of two values below 2^32.
        assert o[3] == "lsl #32"
        self.x[o[0]] = Val(32, [self.word(o[1]), self.word(o[2])])

    def op_and(self, o):
        if "." in o[0]:
            a = self.v[vname(o[1])]
            m = self.v[vname(o[2])].view(a.width)
            self.v[vname(o[0])] = Val(a.width, map(and_range, a.lanes, m.lanes))
        else:
            mask = Machine.imm(o[2])
            self.x[o[0]] = Val(64, [and_range(self.word(o[1]), (mask, mask))])

    # Vector instructions.
    def vadd(self, o):
        (a, w), (b, _) = self.vin(o[1]), self.vin(o[2])
        lanes = []
        for (p, q), (r, s) in zip(a, b):
            lo, hi = p + r, q + s
            if self.wraps and lo >> w:
                lo, hi = lo - (1 << w), hi - (1 << w)
            lanes.append((lo, hi))
        self.vout(o[0], w, lanes)

    def op_eor(self, o):
        # Only with a constant mask of all-zero and all-one 32-bit lanes.
        a, m = self.v[vname(o[1])].view(32), self.v[vname(o[2])].view(32)
        lanes = []
        for (lo, hi), (mlo, mhi) in zip(a.lanes, m.lanes):
            assert mlo == mhi and mlo in (0, M32), "eor with a variable mask"
            lanes.append((lo, hi) if mlo == 0 else (M32 - hi, M32 - lo))
        self.vout(o[0], 32, lanes)

    def op_rev64(self, o):
        a, w = self.vin(o[1])
        self.vout(o[0], w, [a[n ^ 1] for n in range(4)])

    def op_mul(self, o):
        (a, w), (b, _) = self.vin(o[1]), self.vin(o[2])
        self.vout(o[0], w, [(p * r, q * s) for (p, q), (r, s) in zip(a, b)])

    def mull(self, o, acc, high):
        """`umull`/`umlal` (`acc`) on lanes 0, 1 or (`high`) 2, 3."""
        a, b = self.vin(o[1])[0], self.vin(o[2])[0]
        if high:
            a, b = a[2:], b[2:]
        lanes = [(p * r, q * s) for (p, q), (r, s) in zip(a, b)]
        if acc:
            h = self.vin(o[0])[0]
            lanes = [(p + r, q + s) for (p, q), (r, s) in zip(h, lanes)]
        self.vout(o[0], 64, lanes)

    def op_umull(self, o):
        self.mull(o, False, False)

    def op_umull2(self, o):
        self.mull(o, False, True)

    def op_umlal(self, o):
        self.mull(o, True, False)

    def op_umlal2(self, o):
        self.mull(o, True, True)

    def op_usra(self, o):
        n, (h, _), (a, _) = Machine.imm(o[2]), self.vin(o[0]), self.vin(o[1])
        self.vout(o[0], 64, [(p + (r >> n), q + (s >> n)) for (p, q), (r, s) in zip(h, a)])

    def op_ushr(self, o):
        n, (a, w) = Machine.imm(o[2]), self.vin(o[1])
        self.vout(o[0], w, [(lo >> n, hi >> n) for lo, hi in a])

    def op_shl(self, o):
        n, (a, w) = Machine.imm(o[2]), self.vin(o[1])
        self.vout(o[0], w, [(lo << n, hi << n) for lo, hi in a])

    def uzp(self, o, odd):
        lanes = []
        for src in o[1:]:
            val = self.v[vname(src)]
            if val.width == 64:
                # Narrowing 64-bit lanes: each must fit 32 bits.
                assert not odd, "uzp2 of 64-bit lanes"
                lanes += Val(32, val.lanes).lanes
            else:
                lanes += val.view(32).lanes[odd::2]
        self.vout(o[0], 32, lanes)

    def op_uzp1(self, o):
        self.uzp(o, 0)

    def op_uzp2(self, o):
        self.uzp(o, 1)

    def op_trn1(self, o):
        (a, _), (b, _) = self.vin(o[1]), self.vin(o[2])
        self.vout(o[0], 32, [a[0], b[0], a[2], b[2]])

    def op_ext(self, o):
        n = Machine.imm(o[3])
        assert n % 4 == 0
        both = self.v[vname(o[1])].view(32).lanes + self.v[vname(o[2])].view(32).lanes
        self.vout(o[0], 32, list(both[n // 4 : n // 4 + 4]))

    def op_addp(self, o):
        (p, q), (r, s) = self.vin(o[1])[0]
        self.v[vname(o[0])] = Val(64, [(p + r, q + s), (0, 0)])

    def op_sli(self, o):
        n, (d, _), (a, _) = Machine.imm(o[2]), self.vin(o[0]), self.vin(o[1])
        assert all(hi < 1 << n for _, hi in d), "sli would overwrite kept bits"
        # The lane must hold all of `src << n`: no bit may shift out.
        self.vout(o[0], 64, [(p + (r << n), q + (s << n)) for (p, q), (r, s) in zip(d, a)])


def caller_bounds():
    """Bounds of the frame the Rust setup builds, for every `x1` below 2^255
    (its limbs fit their widths): `(x2, z2) = (1, 0)`, here any words as
    they are after a step, and `(x3, z3) = (x1, 1)`."""
    mem = {off: Val.exact(0) for off in range(0, FRAME_BYTES, 8)}
    for off in range(X2, WP, 8):
        mem[off] = TOP64
    limb = [(0, (1 << bits(i)) - 1) for i in range(10)]
    for m in range(5):
        mem[WP + 16 * m] = Val(64, [(0, limb[2 * m][1] | limb[2 * m + 1][1] << 26)])
        mem[WP + 16 * m + 8] = Val.exact(int(m == 0))
    for i in range(10):
        one = int(i == 0)
        mem[W + 8 * i] = Val(32, [limb[i], (one, one)])
        ab = one | (one + TWO_P[klass(i)]) << 32
        mem[ABS + 8 * i] = Val.exact(ab)
        mem[ABD + 8 * i] = Val.exact(ab << (i % 2))
    mem[ABS + 80] = mem[ABS]
    for k, row in enumerate(table([hi for _, hi in limb])):
        for n in range(0, 10, 2):
            mem[TB + 48 * k + 4 * n] = Val(32, [(0, row[n]), (0, row[n + 1])])
    for name, val in CONSTANTS.items():
        mem[OFF[name]], mem[OFF[name] + 8] = Val.exact(val & M64), Val.exact(val >> 64)
    return mem


def prove(program):
    """Proves the limb bounds of every step of every ladder: widens the
    caller's frame bounds by a step's results until a step keeps within
    them, so they hold for every frame the ladder reaches, each step's run
    checking every lane on the way. Returns `(bounds, passes)`."""
    mem = caller_bounds()
    for passes in range(1, 17):
        out = Bounds(mem).run(program)
        wider = {off: join(val, out[off]) for off, val in mem.items()}
        if wider == mem:
            break
        mem = wider
    else:
        raise AssertionError("the limb bounds do not converge")
    # The scalar half's `s_pack51` of (x3, z3), and the Rust caller's after
    # the last step, need their radix-2^51 sums below 2^256.
    for lane in (0, 1):
        top = sum(mem[WP + 16 * m + 8 * lane].view(64).lanes[0][1] << (51 * m) for m in range(5))
        assert top < 1 << 256, "a radix-2^51 sum may reach 2^256"
    return mem, passes


def check(program):
    rng = random.Random(25519)
    top = (1 << 256) - 1
    edges = [0, 1, 19, P - 1, P, P + 1, (1 << 255) - 1, 1 << 255, 2 * P, top - 38, top - 37, top]
    edges255 = [v for v in edges if v < (1 << 255)]
    cases = []
    for _ in range(40):
        cases.append(
            (
                rng.choice(edges255),
                rng.choice(edges),
                rng.choice(edges),
                rng.choice(edges255),
                rng.choice(edges255),
            )
        )
    for _ in range(200):
        cases.append(
            (
                rng.getrandbits(255),
                rng.getrandbits(256),
                rng.getrandbits(256),
                rng.getrandbits(255),
                rng.getrandbits(255),
            )
        )
    for n, (x1, x2, z2, x3, z3) in enumerate(cases):
        for swap in (0, 1):
            machine = Machine(init_frame(x1, x2, z2, x3, z3))
            machine.x["x1"] = M64 if swap else 0
            # Chain a few steps so the step's own outputs are its inputs too.
            state = (x2 % P, z2 % P, x3 % P, z3 % P)
            for _ in range(3):
                machine.run(program)
                state = reference_step(x1 % P, *state, swap)
                got = read_state(machine.mem)
                assert tuple(v % P for v in got) == state, f"case {n} swap {swap}"
                assert got[2] < (1 << 256) and got[3] < (1 << 256)


# ---------------------------------------------------------------- output ----
HEADER = """//! One step of the X25519 Montgomery ladder on AArch64, with the doubling on
//! the general-purpose registers (the four-limb arithmetic of
//! `fe64_aarch64.rs`) and the differential addition on NEON (two field
//! elements in the lanes of ten radix-2^25.5 limb vectors), interleaved in
//! one `asm!` block so the two halves run on different execution units at
//! once.
//!
//! GENERATED by `ladder_aarch64.py` (see there for the schedule, the frame
//! layout and the limb bounds); do not edit by hand.
"""


def render(program):
    lines = [HEADER]
    consts = [
        ("X2", X2),
        ("Z2", Z2),
        ("WP", WP),
        ("W", W),
        ("ABD", ABD),
        ("ABS", ABS),
        ("TB", TB),
        ("CONST", CONST),
    ]
    lines.append("/// Frame size in 64-bit words.")
    lines.append(f"pub(crate) const FRAME_WORDS: usize = {FRAME_BYTES // 8};")
    lines.append("/// Frame offsets of the step's values, in 64-bit words.")
    for name, off in consts:
        lines.append(f"pub(crate) const {name}: usize = {off // 8};")
    lines.append("/// The constants the step reads at `CONST`.")
    lines.append(f"pub(crate) const CONSTANTS: [u64; {2 * len(CONSTANTS)}] = [")
    for val in CONSTANTS.values():
        lines.append(f"    {val & M64:#018x},")
        lines.append(f"    {val >> 64:#018x},")
    lines.append("];")
    lines.append("")
    lines.append("/// Working storage for the step's aligned vector loads and stores.")
    lines.append("#[repr(C, align(16))]")
    lines.append("pub(crate) struct Frame(pub(crate) [u64; FRAME_WORDS]);")
    lines.append("")
    lines.append("/// One ladder step on `frame`; `mask` is all ones when the doubling takes")
    lines.append("/// `(x3, z3)` and zero when it takes `(x2, z2)`.")
    lines.append("#[inline(never)]")
    lines.append("pub(crate) fn step(frame: &mut Frame, mask: u64) {")
    lines.append("    // SAFETY: the block writes only the registers declared below, uses no")
    lines.append("    // stack and accesses memory only at `x0`, the start of `frame`, plus")
    lines.append("    // immediate offsets; the generator checks that each access lies wholly")
    lines.append("    // within the initialized, exclusively borrowed frame and that every")
    lines.append("    // vector offset meets the instruction's alignment. Frame is 16-byte")
    lines.append("    // aligned and the address is zero-extended to u64 on AArch64 ILP32.")
    lines.append("    unsafe {")
    lines.append("        core::arch::asm!(")
    for ins in program:
        lines.append(f'            "{ins}",')
    lines.append('            in("x0") frame.0.as_mut_ptr() as usize as u64,')
    lines.append('            in("x1") mask,')
    regs = clobbers(program)
    for chunk in range(0, len(regs), 6):
        lines.append("            " + " ".join(f'out("{r}") _,' for r in regs[chunk : chunk + 6]))
    lines.append("            options(nostack),")
    lines.append("        );")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main():
    program = step()
    bounds, passes = prove(program)
    check(program)
    text = render(program)
    path = Path(__file__).with_suffix(".rs")
    if sys.argv[1:] == ["--check"]:
        if path.read_text() != text:
            sys.exit(f"{path} differs from the generator's output")
    else:
        assert not sys.argv[1:], "usage: ladder_aarch64.py [--check]"
        path.write_text(text)
    print(f"{len(program)} instructions per step; limb bounds hold after {passes} passes")
    for i in range(10):
        hi = max(hi for _, hi in bounds[W + 8 * i].lanes)
        if hi >> bits(i):
            print(f"(x3, z3) limb {i} at most 2^{bits(i)} + {hi - (1 << bits(i))}")


if __name__ == "__main__":
    main()
