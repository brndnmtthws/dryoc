"""ML-DSA and Ed25519 signatures.

For new applications, prefer ``mldsa65`` when the protocol allows it.
Both ``mldsa65`` and ``mldsa87`` provide FIPS 204 Pure ML-DSA detached
signatures. This module's ``SigningKey`` uses Ed25519 for libsodium
compatibility. Ed25519 and Ed25519ph lack post-quantum protection.
Generating Ed25519 keys and signing with them are deprecated since 2.2.
Loading stored keys and verifying are not.

Example::

    from dryoc.sign import mldsa65

    signing_key = mldsa65.SigningKey.generate()
    signature = signing_key.sign(b"message")
    signing_key.verify_key.verify(signature, b"message")  # raises CryptoError if invalid
"""

from dryoc._dryoc import sign_Ed25519ph as Ed25519ph
from dryoc._dryoc import sign_SigningKey as SigningKey
from dryoc._dryoc import sign_VerifyKey as VerifyKey
from dryoc.sign import mldsa65, mldsa87

__all__ = ["Ed25519ph", "SigningKey", "VerifyKey", "mldsa65", "mldsa87"]
