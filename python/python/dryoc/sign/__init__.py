"""Ed25519 and ML-DSA signatures.

Ed25519 is compatible with libsodium's ``crypto_sign``. Use ``mldsa65``
or ``mldsa87`` for FIPS 204 Pure ML-DSA detached signatures.

Example::

    from dryoc.sign import SigningKey

    signing_key = SigningKey.generate()
    signature = signing_key.sign(b"message")
    signing_key.verify_key.verify(signature, b"message")  # raises CryptoError if invalid
"""

from dryoc._dryoc import sign_Ed25519ph as Ed25519ph
from dryoc._dryoc import sign_SigningKey as SigningKey
from dryoc._dryoc import sign_VerifyKey as VerifyKey
from dryoc.sign import mldsa65, mldsa87

__all__ = ["Ed25519ph", "SigningKey", "VerifyKey", "mldsa65", "mldsa87"]
