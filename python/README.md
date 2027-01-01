# dryoc for Python

**Don't Roll Your Own Crypto.** Typed Python bindings to
[dryoc](https://github.com/brndnmtthws/dryoc), a pure-Rust cryptography
library with SIMD acceleration and post-quantum encryption and signatures.

- Authenticated encryption, public-key boxes, classic and post-quantum sealed
  boxes, encrypted streams, Ed25519, ML-DSA and SLH-DSA signatures, key
  exchange, Argon2 password hashing, BLAKE2b/SHA-2/SHA-3/SHAKE hashing,
  HMAC, HKDF, and post-quantum key encapsulation (ML-KEM-768 and X-Wing).
- Output interoperates with libsodium (and so with PyNaCl, libsodium.js,
  and friends) for the libsodium-defined formats listed in
  [Compatibility](#compatibility).
- No C dependencies: libsodium is not needed at build or run time.
- Typed (`py.typed` and complete stubs), with errors you cannot ignore by
  accident.

## Installation

```sh
uv add dryoc
```

or `pip install dryoc`.

Prebuilt wheels are published for Linux x86_64 and aarch64 (glibc
manylinux and musl/Alpine musllinux), macOS arm64 and Windows x86_64. They
cover CPython 3.11 and newer, free-threaded builds included: an `abi3` wheel
for 3.11 to 3.14, a wheel for free-threaded 3.14t, and an `abi3t` wheel that
both the GIL-enabled and free-threaded builds of 3.15 and newer load. On
other platforms (Intel macOS, Windows on ARM, PyPy) the installer builds from
the source distribution, which needs a Rust toolchain, version 1.89 or newer.

## Quick tour

### Secret-key encryption

```python
from dryoc.secretbox import SecretBox

key = SecretBox.generate()  # or SecretBox(existing_32_byte_key)
message = key.encrypt(b"attack at dawn")  # a random nonce is generated
ciphertext, nonce = message  # EncryptedMessage(ciphertext, nonce)
assert key.decrypt(ciphertext, nonce) == b"attack at dawn"
assert key.decrypt(*message) == b"attack at dawn"
```

### Authenticated encryption with associated data

```python
from dryoc.aead import XChaCha20Poly1305

key = XChaCha20Poly1305.generate()

# `seal` generates a nonce and returns one self-contained blob:
# nonce || ciphertext || tag.
envelope = key.seal(b"card number", associated_data=b"user 42")
assert key.open(envelope, associated_data=b"user 42") == b"card number"

# Or manage nonces yourself, in libsodium's ciphertext || tag format.
message = key.encrypt(b"card number", associated_data=b"user 42")
assert key.decrypt(*message, associated_data=b"user 42") == b"card number"
```

`dryoc.aead.ChaCha20Poly1305` (RFC 8439) is also available; its 96-bit
nonces are too short to pick at random, so it always takes an explicit nonce.

### Public-key encryption (classic)

`dryoc.box.Box` and `dryoc.box.SealedBox` use X25519 and lack post-quantum
protection. For anonymous delivery, both parties can switch to
`dryoc.sealedbox.SealedBox` below. If you need sender authentication,
[migrate at the protocol level](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration):
neither sealed box authenticates the sender.

Generating X25519 keys and encrypting with either class are
[deprecated since 2.2](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#deprecated-in-22)
and emit a `DeprecationWarning`. Loading stored keys and decrypting are not
deprecated.

```python
from dryoc.box import Box, KeyPair, SealedBox

alice, bob = KeyPair.generate(), KeyPair.generate()

# Authenticated between Alice and Bob, using keys from both parties.
message = Box(alice, bob.public_key).encrypt(b"hi Bob")
assert Box(bob, alice.public_key).decrypt(*message) == b"hi Bob"

# Anonymous: anyone can encrypt to Bob; only Bob can decrypt.
sealed = SealedBox(bob.public_key).encrypt(b"a secret admirer")
assert SealedBox(bob).decrypt(sealed) == b"a secret admirer"
```

### Post-quantum sealed boxes and key encapsulation

`dryoc.sealedbox.SealedBox` encrypts anonymously to an X-Wing public key using
dryoc's fixed HPKE base-mode profile (not a libsodium sealed box or generic
RFC 9180 container). Both sides must use X-Wing keys and this format.

```python
from dryoc.kem import xwing
from dryoc import sealedbox

recipient = xwing.KeyPair.generate()  # X-Wing: ML-KEM-768 + X25519

sealed = sealedbox.SealedBox(recipient.public_key).encrypt(b"confidential payload")
assert sealedbox.SealedBox(recipient).decrypt(sealed) == b"confidential payload"

ciphertext, shared_secret = recipient.public_key.encapsulate()
assert recipient.decapsulate(ciphertext) == shared_secret
```

For migration, generate a fresh X-Wing pair and distribute its public key
through a trusted channel. Keep the classical key under a separate key ID
for legacy records. Select the decoder using the expected record version
and key ID. See the [migration guide](https://github.com/brndnmtthws/dryoc/blob/main/POST_QUANTUM.md#designing-for-safe-migration).

Limit incoming records before buffering them. For a 1 MiB payload limit,
allow at most `(1 << 20) + sealedbox.SealedBox.OVERHEAD` wire bytes.
Decryption raises `InvalidInputError` for malformed lengths or low-order
X25519 encapsulations and `CryptoError` for authentication failures.
Catch `DryocError` to handle both as rejected records.

`dryoc.kem.mlkem768` offers ML-KEM-768 (FIPS 203) alone, for protocols that
specify it or policies that require NIST-approved key establishment. NIST
[does not yet accept X-Wing](https://github.com/brndnmtthws/dryoc/blob/main/POST_QUANTUM.md#nist-transition-dates)
as an approved hybrid. A KEM establishes a shared secret; it does not encrypt
messages or authenticate the sender.

### Encrypted streams

```python
from dryoc.secretstream import Decryptor, Encryptor, Key, Tag

key = Key.generate()
with Encryptor(key) as encryptor:
    header = encryptor.header
    chunks = [
        encryptor.push(b"first chunk"),
        encryptor.push(b"last chunk", tag=Tag.FINAL),
    ]

received = []
with Decryptor(key, header) as decryptor:
    for chunk in chunks:
        message, tag = decryptor.pull(chunk)
        received.append(message)
assert received == [b"first chunk", b"last chunk"]
```

Reordered, duplicated, dropped or modified chunks raise `CryptoError`. Used
as context managers, both sides wipe their state on exit, and they raise if
the block ends before the `Tag.FINAL` message, so a truncated stream is never
mistaken for a complete one.

### Signatures

For new applications, prefer **ML-DSA-65** when your protocol allows it.
If you already use Ed25519, see the
[NIST transition dates](https://github.com/brndnmtthws/dryoc/blob/main/POST_QUANTUM.md#nist-transition-dates)
and [release-signing key rotation example](https://github.com/brndnmtthws/dryoc/blob/main/POST_QUANTUM.md#rotating-a-release-signing-root).

#### Post-quantum signatures

```python
from dryoc.sign import mldsa65

signing_key = mldsa65.SigningKey.generate()
context = b"manifest-v1"
message = b"release manifest"
signature = signing_key.sign(message, context=context)

# The verifier gets these public key bytes through a trusted channel.
verify_key = mldsa65.VerifyKey.from_bytes(bytes(signing_key.verify_key))
verify_key.verify(signature, message, context=context)
```

Use `dryoc.sign.mldsa87` if your protocol requires ML-DSA-87, or
`dryoc.slh_dsa.shake_128s` for a hash-based alternative with larger signatures
and slower signing. These schemes produce detached signatures, not the
libsodium `crypto_sign` format. The verifier needs a trusted verification
key and the same context, if supplied; the context is not part of the
signature. Keep `bytes(signing_key)` secret: it exports a 32-byte seed for
ML-DSA or the raw FIPS 205 secret key for SLH-DSA.

ML-DSA-65, ML-DSA-87, and SLH-DSA-SHAKE-128s debuted in Rust in 2.1.0.
Python bindings are available starting in 2.1.1.

#### Ed25519 for libsodium compatibility

`dryoc.sign.SigningKey` uses Ed25519. For incremental signing, use
`dryoc.sign.Ed25519ph` only if the verifier also uses Ed25519ph.
Neither scheme provides post-quantum protection.

Generating Ed25519 keys and signing are
[deprecated since 2.2](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#deprecated-in-22)
and emit a `DeprecationWarning`. Loading stored keys and verifying are not
deprecated.

```python
from dryoc import CryptoError
from dryoc.sign import SigningKey

signing_key = SigningKey.generate()
signature = signing_key.sign(b"release v2.0.0")

verify_key = signing_key.verify_key  # share bytes(verify_key)
verify_key.verify(signature, b"release v2.0.0")  # returns None, or raises
try:
    verify_key.verify(signature, b"release v6.6.6")
except CryptoError:
    print("forgery detected")
```

### Password hashing

```python
from dryoc import CryptoError, pwhash, random_bytes

stored = pwhash.hash("correct horse battery staple")  # "$argon2id$v=19$..."
pwhash.verify(stored, "correct horse battery staple")  # raises CryptoError if wrong

salt = random_bytes(pwhash.SALT_SIZE)
key = pwhash.derive_key("passphrase", salt, strength=pwhash.Strength.MODERATE)
assert len(key) == 32
```

Presets are `Strength.INTERACTIVE` (the default), `MODERATE` and
`SENSITIVE`, as in libsodium; `opslimit` and `memlimit` override them.
Hashing runs with the GIL released.

### Key exchange

`dryoc.kx` uses libsodium's X25519 key exchange and lacks post-quantum
protection. Obtain peer public keys through a trusted channel. When
[migrating sessions](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#choosing-a-migration),
use a protocol that authenticates the peers and derives separate keys for
each direction. A KEM alone provides neither property.

Generating key pairs and deriving session keys are
[deprecated since 2.2](https://github.com/brndnmtthws/dryoc/blob/main/PUBLIC_KEY_APIS.md#deprecated-in-22)
and emit a `DeprecationWarning`. Loading stored keys is not deprecated, but
recomputing old session keys uses the same functions, so it warns too.

```python
from dryoc import kx
from dryoc.secretbox import SecretBox

client, server = kx.KeyPair.generate(), kx.KeyPair.generate()
client_keys = kx.client_session_keys(client, server.public_key)
server_keys = kx.server_session_keys(server, client.public_key)

message = SecretBox(client_keys.tx).encrypt(b"hello server")
assert SecretBox(server_keys.rx).decrypt(*message) == b"hello server"
```

### Hashing

The hashers follow the `hashlib` interface; the lowercase functions are
one-shot.

```python
from dryoc import hash

assert hash.sha256(b"abc") == hash.Sha256(b"abc").digest()

h = hash.Blake2b(digest_size=32, key=b"k" * 32)  # keyed BLAKE2b
h.update(b"streamed ")
h.update(b"input")
tag = h.hexdigest()

xof = hash.TurboShake128(b"seed material")
reader = xof.reader()
first, second = reader.read(32), reader.read(32)
```

`Blake2b` follows libsodium's `crypto_generichash`, so its default digest is
32 bytes (`hashlib.blake2b` defaults to 64). Also available: `Sha512`,
`Sha3_256`, `Sha3_512`, `Shake128`, `Shake256` and `TurboShake256`.

### MACs and key derivation

```python
from dryoc import kdf, mac

key = mac.HmacSha512256.generate_key()
tag = mac.hmac_sha512256(key, b"message")
mac.HmacSha512256(key, b"message").verify(tag)  # constant time; raises on mismatch

master = kdf.Kdf.generate(context=b"MyApp v1")  # libsodium crypto_kdf
encryption_key, signing_seed = master.derive(1), master.derive(2)

okm = kdf.hkdf_sha256(b"input keying material", salt=b"salt", info=b"purpose")
```

`mac` also provides `HmacSha256`, `HmacSha512` and the one-time
authenticator `Poly1305`.

## Conventions

- **Keys are objects.** Create them with `generate()`, from raw bytes with
  `Cls(data)` / `Cls.from_bytes(data)`, or (for key pairs) `from_seed()` and
  `from_secret_key()`. Wrong lengths raise `InvalidInputError`, which is a
  `ValueError`.
- **Secrets stay secret.** Secret keys have a redacted `repr`, compare in
  constant time, are unhashable and unpicklable, and are wiped from memory
  when garbage-collected. Export them deliberately with `bytes(key)`.
- **Failures raise.** Every dryoc exception derives from
  `dryoc.DryocError`. Authentication, decryption and verification failures
  raise `dryoc.CryptoError`; nothing returns `None` or `False` to signal a
  forgery.
- **Any bytes-like input.** `bytes`, `bytearray`, `memoryview`, `array`,
  NumPy arrays and other buffer-protocol objects are accepted; results are
  `bytes`. Mutable buffers are copied (and the copy wiped) before use, so
  another thread cannot change them mid-operation. A `bytearray` is copied
  atomically with respect to its own methods, even on free-threaded CPython;
  writing to other buffers (a `memoryview`, `array`, NumPy array) from
  another thread while a call copies them is a race, as with `hashlib`.
- **Threads.** Password hashing, post-quantum signing, verification and key
  generation, and operations on inputs of 2 KiB or more run with the GIL
  released. Key objects are immutable; stateful objects (hashers, MACs,
  streams) serialize concurrent calls. The extension supports free-threaded
  CPython.

## Compatibility

Supported libsodium operations match libsodium's wire formats:
`crypto_secretbox_easy`, `crypto_box_easy`, `crypto_box_seal`,
`crypto_aead_*chacha20poly1305_ietf`, `crypto_secretstream_xchacha20poly1305`,
`crypto_sign` (combined and detached), `crypto_kx`, `crypto_kdf`,
`crypto_generichash`, `crypto_pwhash_str`, `crypto_kem_xwing`, and
`crypto_kem_mlkem768`. The `aead` envelope (`seal`/`open`) and the
post-quantum `dryoc.sealedbox` use dryoc's own formats (shared with dryoc's
Rust API, not libsodium); see the [dryoc documentation](https://docs.rs/dryoc).

## Security

dryoc has not undergone a third-party security audit. Follow the documented
nonce and key rules, and see the
[project repository](https://github.com/brndnmtthws/dryoc) for details.

## License

MIT
