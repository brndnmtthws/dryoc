"""Pure ML-DSA-87 detached signatures (FIPS 204, NIST security category 5).

``bytes(signing_key)`` exports only the 32-byte secret seed, not the expanded
FIPS 204 secret key. ``bytes(verify_key)`` and detached signatures use the raw
FIPS 204 encodings. If you sign with a context, supply the same context when
verifying; it is not stored in the signature.
"""

from dryoc._dryoc import mldsa87_SigningKey as SigningKey
from dryoc._dryoc import mldsa87_VerifyKey as VerifyKey

__all__ = ["SigningKey", "VerifyKey"]
