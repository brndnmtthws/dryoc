"""Post-quantum key encapsulation.

* :mod:`dryoc.kem.xwing` -- X-Wing, the hybrid of ML-KEM-768 and X25519
  used by libsodium's ``crypto_kem``. Prefer it by default: ML-KEM-768
  provides the post-quantum protection, and X25519 keeps classical security
  if ML-KEM-768 fails.
* :mod:`dryoc.kem.mlkem768` -- ML-KEM-768 (FIPS 203) alone, for protocols
  that specify it or policies that require NIST-approved key establishment.
  NIST does not yet accept X-Wing as an approved hybrid.

Example::

    from dryoc.kem import xwing

    recipient = xwing.KeyPair.generate()
    ciphertext, sender_secret = recipient.public_key.encapsulate()
    assert recipient.decapsulate(ciphertext) == sender_secret
"""

from dryoc.kem import mlkem768, xwing

__all__ = ["mlkem768", "xwing"]
