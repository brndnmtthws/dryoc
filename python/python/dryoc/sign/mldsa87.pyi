from typing import ClassVar, Self, final

from typing_extensions import Buffer

__all__ = ["SigningKey", "VerifyKey"]

@final
class VerifyKey:
    """An ML-DSA-87 public key, used to verify signatures."""

    SIZE: ClassVar[int]
    """Length of the key in bytes."""
    def __new__(cls, key: Buffer) -> Self:
        """Creates the key from its raw bytes."""
    @classmethod
    def from_bytes(cls, key: Buffer) -> Self:
        """Creates the key from its raw bytes."""
    def verify(self, signature: Buffer, message: Buffer, *, context: Buffer | None = None) -> None:
        """Checks a detached signature over `message`.

        Use the same `context` as at signing, or omit it for an empty context.
        Raises `CryptoError` if the signature is invalid, or `InvalidInputError`
        if the signature has the wrong length or the context exceeds 255 bytes.
        """
    def __bytes__(self) -> bytes:
        """Returns the raw key bytes."""
    def __eq__(self, value: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class SigningKey:
    """An ML-DSA-87 signing key.

    Its raw form (`bytes(key)`) is only the 32-byte secret seed, not an
    expanded FIPS 204 secret key. The repr never shows the seed.
    """

    SIZE: ClassVar[int]
    """Length of the raw signing key (the seed) in bytes."""
    SEED_SIZE: ClassVar[int]
    """Length of a seed in bytes."""
    SIGNATURE_SIZE: ClassVar[int]
    """Length of a signature in bytes."""
    __hash__: ClassVar[None]
    def __new__(cls, secret_key: Buffer) -> Self:
        """Loads a 32-byte secret seed and derives the signing key."""
    @classmethod
    def from_bytes(cls, secret_key: Buffer) -> Self:
        """Loads a 32-byte secret seed and derives the signing key."""
    @classmethod
    def from_seed(cls, seed: Buffer) -> Self:
        """Deterministically derives a signing key from a 32-byte `seed`.

        Use a fresh, uniformly random seed dedicated to this parameter set.
        """
    @classmethod
    def generate(cls) -> Self:
        """Generates a new random signing key."""
    @property
    def verify_key(self) -> VerifyKey:
        """The matching public key."""
    def to_seed(self) -> bytes:
        """Exports the 32-byte seed. Handle the result as a secret."""
    def sign(self, message: Buffer, *, context: Buffer | None = None) -> bytes:
        """Returns a detached signature of `message` using fresh randomness.

        The optional `context` defaults to empty and is not stored in the
        signature. Raises `InvalidInputError` if the context exceeds 255
        bytes.
        """
    def __bytes__(self) -> bytes:
        """Exports the 32-byte seed. Handle the result as a secret."""
    def __eq__(self, value: object, /) -> bool: ...
