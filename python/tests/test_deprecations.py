"""Creating X25519 boxes, session keys, Ed25519 signatures and random key
pairs is deprecated. Reading existing data and loading stored keys is not."""

import ast
import warnings
from collections.abc import Callable

import pytest
from test_stubs import STUBS, module_name

from dryoc import box, kx, sign

ALICE = box.KeyPair.from_seed(b"a" * 32)
BOB = box.KeyPair.from_seed(b"b" * 32)
SIGNER = sign.SigningKey.from_seed(b"s" * 32)
NONCE = bytes(24)

# Data that an application stored before it migrated, created with libsodium.
BOXED = bytes.fromhex("61ed12fd0cb3feeed7942c5ef09a69b0929f3303a6ef1b")
SEALED = bytes.fromhex(
    "40c9d825876fd66c9739f9ae5953e8e36001de6195fbab5220760951ff45496e"
    "905d1bf902cb834326c1ac0c93b5e6ccd007181e74cb44"
)
SIGNATURE = bytes.fromhex(
    "8a485e5bba1539adf0aba67bdb4ad0881657554b17d44d92b0840f1883c81ec0"
    "2429d28aaba49341211afbe2275081b4ada3070bc8153587f02d831f154ea002"
)
PREHASHED_SIGNATURE = bytes.fromhex(
    "bd02128d9a7c08e9ea878aa7c14da9cb9be58bd3a869e1fe2f8a6f03aea4641d"
    "48344a76eaed2a63dfad33fcccb61d1de51fbc8024587f8aac764ed7a6b2900f"
)

CREATE: dict[str, Callable[[], object]] = {
    "dryoc.box.Box.encrypt": lambda: box.Box(ALICE, BOB.public_key).encrypt(b"message", NONCE),
    "dryoc.box.KeyPair.generate": box.KeyPair.generate,
    "dryoc.box.SealedBox.encrypt": lambda: box.SealedBox(BOB.public_key).encrypt(b"message"),
    "dryoc.box.SecretKey.generate": box.SecretKey.generate,
    "dryoc.kx.client_session_keys": lambda: kx.client_session_keys(ALICE, BOB.public_key),
    "dryoc.kx.server_session_keys": lambda: kx.server_session_keys(BOB, ALICE.public_key),
    "dryoc.sign.Ed25519ph.sign": lambda: sign.Ed25519ph(b"message").sign(SIGNER),
    "dryoc.sign.SigningKey.generate": sign.SigningKey.generate,
    "dryoc.sign.SigningKey.sign": lambda: SIGNER.sign(b"message"),
    "dryoc.sign.SigningKey.sign_combined": lambda: SIGNER.sign_combined(b"message"),
}


def stub_messages() -> dict[str, str]:
    """Returns the ``@deprecated`` message of every deprecated stub."""
    found: dict[str, str] = {}

    def visit(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                visit(node.body, f"{prefix}.{node.name}")
            elif isinstance(node, ast.FunctionDef):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call):
                        found[f"{prefix}.{node.name}"] = ast.literal_eval(decorator.args[0])

    for stub in STUBS:
        visit(ast.parse(stub.read_text()).body, module_name(stub))
    return found


@pytest.mark.parametrize("name", CREATE)
def test_creating_warns_at_the_caller_with_the_stub_message(name: str) -> None:
    with pytest.warns(DeprecationWarning) as caught:
        assert CREATE[name]() is not None
    assert [str(warning.message) for warning in caught] == [stub_messages()[name]]
    assert caught[0].filename == __file__


def test_every_deprecated_stub_is_tested() -> None:
    assert stub_messages().keys() == CREATE.keys()


def test_warnings_raised_as_errors_leave_the_object_usable() -> None:
    message = sign.Ed25519ph(b"message")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with pytest.raises(DeprecationWarning):
            message.sign(SIGNER)
    message.verify(PREHASHED_SIGNATURE, SIGNER.verify_key)


def test_reading_does_not_warn() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert box.KeyPair.from_seed(b"b" * 32) == BOB
        assert box.KeyPair.from_secret_key(bytes(BOB.secret_key)) == BOB
        assert box.SecretKey(bytes(BOB.secret_key)).public_key == BOB.public_key
        assert box.Box(BOB, ALICE.public_key).decrypt(BOXED, NONCE) == b"message"
        assert box.SealedBox(BOB).decrypt(SEALED) == b"message"

        assert sign.SigningKey.from_seed(SIGNER.to_seed()) == SIGNER
        assert sign.SigningKey.from_bytes(bytes(SIGNER)) == SIGNER
        verify_key = sign.VerifyKey(bytes(SIGNER.verify_key))
        verify_key.verify(SIGNATURE, b"message")
        assert verify_key.verify_combined(SIGNATURE + b"message") == b"message"
        sign.Ed25519ph(b"message").verify(PREHASHED_SIGNATURE, verify_key)
