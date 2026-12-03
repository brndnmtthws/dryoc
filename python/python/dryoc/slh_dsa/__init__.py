"""Hash-based post-quantum signatures (FIPS 205).

The ``shake_128s`` module provides SLH-DSA-SHAKE-128s detached signatures.
"""

from dryoc.slh_dsa import shake_128s

__all__ = ["shake_128s"]
