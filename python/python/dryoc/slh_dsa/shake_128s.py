"""Pure SLH-DSA-SHAKE-128s signatures (FIPS 205).

Signing uses fresh randomness and returns a detached signature. Verification
also accepts valid deterministic signatures. This module does not implement
prehashed HashSLH-DSA.
"""

from dryoc._dryoc import shake_128s_SigningKey as SigningKey
from dryoc._dryoc import shake_128s_VerifyKey as VerifyKey

__all__ = ["SigningKey", "VerifyKey"]
