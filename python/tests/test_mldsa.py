"""Pure ML-DSA signatures and NIST ACVP known answers for both parameter sets."""

import pytest
from conftest import flip, load_vectors

from dryoc import CryptoError, InvalidInputError
from dryoc.sign import mldsa65, mldsa87

PARAMETER_SETS = [pytest.param(mldsa65, id="mldsa65"), pytest.param(mldsa87, id="mldsa87")]


@pytest.mark.parametrize(
    ("module", "fixture"),
    [
        (mldsa65, "mldsa65_acvp_siggen.txt"),
        (mldsa87, "mldsa87_acvp_siggen.txt"),
    ],
    ids=["mldsa65", "mldsa87"],
)
def test_acvp_keygen_and_verify(module, fixture: str) -> None:
    for record in load_vectors(fixture, algorithm="mldsa"):
        seed = bytes.fromhex(record["seed"])
        public_key = bytes.fromhex(record["pk"])
        signature = bytes.fromhex(record["signature"])
        message = bytes.fromhex(record["message"])
        context = bytes.fromhex(record["context"])
        signing_key = module.SigningKey.from_seed(seed)
        assert bytes(signing_key.verify_key) == public_key
        verify_key = module.VerifyKey(public_key)
        assert verify_key.verify(signature, message, context=context or None) is None


@pytest.mark.parametrize("module", PARAMETER_SETS)
def test_generated_key_and_seed_round_trip(module) -> None:
    generated = module.SigningKey.generate()
    seed = bytes(generated)
    assert len(seed) == module.SigningKey.SIZE == module.SigningKey.SEED_SIZE == 32
    assert generated.to_seed() == seed
    assert module.SigningKey(bytearray(seed)) == generated
    rebuilt = module.SigningKey.from_bytes(memoryview(seed))
    verify_key = module.VerifyKey.from_bytes(bytes(generated.verify_key))

    message = b"ML-DSA message"
    context = bytes(range(255))
    signature = rebuilt.sign(bytearray(message), context=memoryview(context))
    assert len(signature) == module.SigningKey.SIGNATURE_SIZE
    verify_key.verify(memoryview(signature), message, context=context)

    # Omission and an explicitly empty context are interoperable.
    verify_key.verify(rebuilt.sign(b""), b"", context=b"")


@pytest.mark.parametrize("module", PARAMETER_SETS)
def test_verification_rejects_authentication_failures(module) -> None:
    signing_key = module.SigningKey.from_seed(bytes(range(32)))
    other_key = module.SigningKey.from_seed(bytes(reversed(range(32)))).verify_key
    verify_key = signing_key.verify_key
    message = b"authenticated message"
    context = b"example protocol"
    signature = signing_key.sign(message, context=context)

    with pytest.raises(CryptoError):
        verify_key.verify(flip(signature), message, context=context)
    with pytest.raises(CryptoError):
        verify_key.verify(signature, flip(message), context=context)
    with pytest.raises(CryptoError):
        verify_key.verify(signature, message)
    with pytest.raises(CryptoError):
        other_key.verify(signature, message, context=context)


@pytest.mark.parametrize("module", PARAMETER_SETS)
@pytest.mark.parametrize("delta", [-1, 1])
def test_rejects_wrong_key_lengths(module, delta: int) -> None:
    seed = bytes(module.SigningKey.SIZE + delta)
    with pytest.raises(InvalidInputError):
        module.SigningKey(seed)
    with pytest.raises(InvalidInputError):
        module.SigningKey.from_bytes(seed)
    with pytest.raises(InvalidInputError):
        module.SigningKey.from_seed(seed)

    public_key = bytes(module.VerifyKey.SIZE + delta)
    with pytest.raises(InvalidInputError):
        module.VerifyKey(public_key)
    with pytest.raises(InvalidInputError):
        module.VerifyKey.from_bytes(public_key)


@pytest.mark.parametrize("module", PARAMETER_SETS)
def test_rejects_wrong_signature_and_context_lengths(module) -> None:
    signing_key = module.SigningKey.from_seed(bytes(range(32)))
    verify_key = signing_key.verify_key
    message = b"authenticated message"
    signature = signing_key.sign(message)
    context = bytes(256)

    for malformed in (signature[:-1], signature + b"\x00"):
        with pytest.raises(InvalidInputError):
            verify_key.verify(malformed, message)
    with pytest.raises(InvalidInputError):
        signing_key.sign(message, context=context)
    with pytest.raises(InvalidInputError):
        verify_key.verify(signature, message, context=context)
