"""FIPS 205 known answers and SLH-DSA-SHAKE-128s signing behavior."""

import pytest
from conftest import flip, load_vectors

from dryoc import CryptoError, InvalidInputError
from dryoc.slh_dsa.shake_128s import SigningKey, VerifyKey


def test_acvp_secret_import() -> None:
    for record in load_vectors("shake_128s_acvp_keygen.txt", algorithm="slh_dsa"):
        raw_key = bytes.fromhex(record["sk"])
        key = SigningKey.from_bytes(memoryview(raw_key))
        assert bytes(key) == raw_key
        assert bytes(key.verify_key) == bytes.fromhex(record["pk"])


def test_secret_import_rejects_incorrect_public_root() -> None:
    record = load_vectors("shake_128s_acvp_keygen.txt", algorithm="slh_dsa")[0]
    with pytest.raises(InvalidInputError):
        SigningKey(flip(bytes.fromhex(record["sk"]), index=-1))


def test_acvp_verify() -> None:
    for record in load_vectors("shake_128s_acvp_sigver.txt", algorithm="slh_dsa"):
        key = VerifyKey.from_bytes(bytes.fromhex(record["pk"]))
        signature = bytes.fromhex(record["signature"])
        message = bytes.fromhex(record["message"])
        context = bytes.fromhex(record["context"])
        if record["testPassed"] == "false":
            wrong_size = len(signature) != SigningKey.SIGNATURE_SIZE
            error = InvalidInputError if wrong_size else CryptoError
            with pytest.raises(error):
                key.verify(signature, message, context=context)
        elif context:
            key.verify(signature, message, context=context)
        else:
            key.verify(signature, message)


def test_sign_and_verify_with_maximum_context() -> None:
    key = SigningKey.generate()
    verify_key = key.verify_key
    message = b"release manifest"
    context = bytes(range(255))
    signature = key.sign(memoryview(message), context=bytearray(context))
    assert len(signature) == SigningKey.SIGNATURE_SIZE
    verify_key.verify(bytearray(signature), message, context=context)
    with pytest.raises(CryptoError):
        verify_key.verify(signature, message, context=flip(context))
    with pytest.raises(CryptoError):
        verify_key.verify(signature, flip(message), context=context)
    with pytest.raises(InvalidInputError):
        key.sign(message, context=context + b"\0")
    with pytest.raises(InvalidInputError):
        verify_key.verify(signature, message, context=context + b"\0")


@pytest.mark.parametrize("delta", [-1, 1])
def test_rejects_wrong_lengths(delta: int) -> None:
    with pytest.raises(InvalidInputError):
        SigningKey(bytes(SigningKey.SIZE + delta))
    with pytest.raises(InvalidInputError):
        VerifyKey(bytes(VerifyKey.SIZE + delta))
    key = VerifyKey(bytes(VerifyKey.SIZE))
    with pytest.raises(InvalidInputError):
        key.verify(bytes(SigningKey.SIGNATURE_SIZE + delta), b"")
