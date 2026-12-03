"""Pure SLH-DSA-SHAKE-128s signatures (FIPS 205)."""

from typing import ClassVar, Self, final

from typing_extensions import Buffer

__all__ = ["SigningKey", "VerifyKey"]

@final
class VerifyKey:
    """An SLH-DSA-SHAKE-128s public key, used to verify signatures."""

    SIZE: ClassVar[int]
    """Length of the key in bytes."""
    def __new__(cls, key: Buffer) -> Self:
        """Creates the key from its raw bytes."""
    @classmethod
    def from_bytes(cls, key: Buffer) -> Self:
        """Creates the key from its raw bytes."""
    def verify(self, signature: Buffer, message: Buffer, *, context: Buffer | None = None) -> None:
        """Checks a detached SLH-DSA-SHAKE-128s `signature` over `message`.

        Use the same `context` as the signer (at most 255 bytes). `None`
        means an empty context. Raises `CryptoError` if the signature
        does not verify.
        """
    def __bytes__(self) -> bytes:
        """Returns the raw key bytes."""
    def __eq__(self, value: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class SigningKey:
    """An SLH-DSA-SHAKE-128s signing key.

    Its raw form (`bytes(key)`) is the 64-byte FIPS 205 secret key. The
    repr never shows it.
    """

    SIZE: ClassVar[int]
    """Length of the raw FIPS 205 secret key in bytes."""
    SIGNATURE_SIZE: ClassVar[int]
    """Length of a signature in bytes."""
    __hash__: ClassVar[None]
    def __new__(cls, secret_key: Buffer) -> Self:
        """Loads a 64-byte FIPS 205 secret key, checking its public root."""
    @classmethod
    def from_bytes(cls, secret_key: Buffer) -> Self:
        """Loads a 64-byte FIPS 205 secret key, checking its public root."""
    @classmethod
    def generate(cls) -> Self:
        """Generates a new random signing key."""
    @property
    def verify_key(self) -> VerifyKey:
        """The matching public key."""
    def sign(self, message: Buffer, *, context: Buffer | None = None) -> bytes:
        """Returns a 7,856-byte detached signature of `message` using fresh
        randomness.

        `context` is an application-specific byte string of at most 255 bytes.
        `None` means an empty context.
        """
    def __bytes__(self) -> bytes:
        """Exports the 64-byte FIPS 205 secret key. Handle it as a secret."""
    def __eq__(self, value: object, /) -> bool: ...
