# Which dryoc APIs authenticate a sender?

Start with the public key your application already trusts. Pinning, a validated
certificate, or an authenticated directory can bind a key to a peer or role.
Parsing a key, checking a curve point, or finding a matching key ID does not
establish that binding.

In the table, Classic names are under `dryoc::classic`, Rustaceous names are
under `dryoc::`, and Python names are under `dryoc.`. A dash means the binding
has no direct counterpart.

| Operation | Rust Classic | Rustaceous | Python | What the recipient or verifier learns |
| --- | --- | --- | --- | --- |
| Authenticated box | `crypto_box` easy/detached, including `beforenm` / `afternm` | `dryocbox::DryocBox` encrypt/decrypt and precalculated variants, `precalc::PrecalcSecretKey` | `box.Box` | The recipient verifies the message using their secret key and the expected peer's public key. Either endpoint, or anyone with the precomputed secret, can produce the same tag. The recipient cannot use the box to prove to a third party who sent it. |
| Classical sealed box | `crypto_box::crypto_box_seal` / `crypto_box_seal_open` | `dryocbox::DryocBox` seal/open | `box.SealedBox` | Anyone can encrypt to the recipient's X25519 public key. The ephemeral key identifies no long-term sender. |
| Hybrid sealed box | — | `dryocsealedbox::DryocSealedBox` seal/open | `sealedbox.SealedBox` | HPKE base mode with X-Wing also lets anyone encrypt. Opening checks ciphertext integrity under the derived key. |
| Directional session keys | `crypto_kx` client/server session keys | `kx::Session::new_client` / `new_server` | `kx.client_session_keys` / `server_session_keys` | Given trusted static peer keys, both ends derive matching transmit/receive keys. Derivation alone provides no evidence the peer participated. Authenticated traffic can demonstrate shared-key possession to a peer. Both ends know each traffic key. |
| Raw X25519 | `crypto_core::crypto_scalarmult` / `crypto_scalarmult_base` | — | — | Scalar multiplication derives a secret or public point. It authenticates no message and verifies no peer identity. |
| Key encapsulation | `crypto_kem` (X-Wing), `crypto_kem_xwing`, `crypto_kem_mlkem768` | `kem` (X-Wing), `kem::xwing`, `kem::mlkem768` | `kem.xwing`, `kem.mlkem768` | Anyone can encapsulate to the public key. Decapsulation supplies secret material without identifying the encapsulator or confirming peer presence. |
| Ed25519 / Ed25519ph signatures | `crypto_sign` combined/detached, multipart init/update/final for Ed25519ph | `sign::SigningKeyPair`, `sign::SignedMessage`, `sign::Ed25519phSigner` | `sign.SigningKey`, `sign.VerifyKey`, `sign.Ed25519ph` | Anyone with the trusted verification key can check the signature made with the corresponding secret key. Ed25519ph requires its own verification mode. |
| Post-quantum signatures | — | `sign::mldsa65`, `sign::mldsa87`, `slh_dsa::shake_128s` | `sign.mldsa65`, `sign.mldsa87`, `slh_dsa.shake_128s` | As with Ed25519, a third party can verify a signature under the trusted public key. Verification must use the same scheme and context as signing. |
| Ed25519 to X25519 key conversion | `crypto_sign_ed25519` public/secret `*_to_curve25519` | — | — | Converts related key material. Conversion adds no proof of identity, authorization for a second use, or post-quantum protection. |

## Choosing a migration

`DryocBox` and `kx` rely on X25519 alone for key agreement. Like Ed25519
and Ed25519ph signatures, they offer no post-quantum protection. See the
[NIST transition dates](POST_QUANTUM.md#nist-transition-dates) for planning.

- **Anonymous delivery.** Moving from classical to hybrid sealed boxes preserves
  sender anonymity at the encryption layer. Obtain the recipient's fresh X-Wing
  public key through a trusted channel and agree on the format. Old keys and
  ciphertexts are incompatible. Transport metadata and message contents can
  still identify the sender.
- **Peer-authenticated messages or sessions.** Replacing an authenticated box
  with either sealed box loses peer authentication. Replacing `crypto_kx` with
  a bare KEM also loses the static peer-key binding and directional traffic-key
  derivation. Migrate at the authenticated protocol layer and check its identity,
  key confirmation and traffic-key rules. Adding a public signature changes the
  repudiability of shared-key messages and can identify the signer to readers.
- **Raw DH or KEM inside a protocol.** Follow the protocol's specified key
  exchange, KDF and transcript binding. X-Wing takes a new recipient key and
  changes the exchanged bytes. Encapsulation alone supplies neither an
  authenticated session nor a replacement for a static X25519 peer identity.
- **Release approval.** Prefer ML-DSA-65 when your protocol permits it.
  A signature can travel through an untrusted mirror.
  It authenticates signed bytes to a key. The verifier's role policy decides
  whether that key can approve this release. It provides no evidence about the
  network sender. Keep the role binding across a key change using the
  [tested TUF rotation](POST_QUANTUM.md#rotating-a-release-signing-root).

## Deprecated in 2.2

Starting with 2.2, dryoc warns when you create new data with APIs that rely on
X25519 alone or on Ed25519. Their output has not changed, and they stay
available in every 2.x release.

| Deprecated | Rust | Python | Use instead |
| --- | --- | --- | --- |
| Encrypting an authenticated box | `DryocBox::encrypt`, `precalc_encrypt` and their `_to_vecbox` versions | `box.Box.encrypt` | No direct replacement. [Migrate the protocol](#choosing-a-migration) to keep sender authentication. |
| Sealing a classical box | `DryocBox::seal`, `seal_to_vecbox` | `box.SealedBox.encrypt` | `DryocSealedBox`, or `sealedbox.SealedBox` in Python, with an X-Wing key |
| Deriving session keys | `kx::Session::new_client`, `new_server` | `kx.client_session_keys`, `server_session_keys` | No direct replacement. [Migrate the protocol](#choosing-a-migration) to keep peer authentication. |
| Signing with Ed25519 or Ed25519ph | `SigningKeyPair::sign`, `sign_to_vecbox`, `Ed25519phSigner::finalize` | `sign.SigningKey.sign`, `sign_combined`, `sign.Ed25519ph.sign` | `sign::mldsa65`, or `sign.mldsa65` in Python, if your protocol allows it |
| Generating X25519 or Ed25519 key pairs | `generate`, `generate_locked_keypair` and `generate_readonly_locked_keypair` on `keypair::KeyPair` and `sign::SigningKeyPair` | `box.KeyPair.generate`, `box.SecretKey.generate`, `sign.SigningKey.generate` | X-Wing keys for sealed boxes, ML-DSA-65 keys for signatures |

**Reading existing data is not deprecated.** You can still decrypt and open
boxes, verify signatures, and load stored keys from a seed or secret key
without warnings. The one exception is `kx`: recomputing old session keys uses
the same calls as deriving new ones, so it warns too.

**If a protocol requires these formats,** you can keep using them:

- In Rust, put `#[allow(deprecated)]` on the calling item. The
  libsodium-compatible Classic API is not deprecated and does not warn.
- In Python, ignore the warnings by message:

  ```python
  import warnings

  warnings.filterwarnings("ignore", message=r"dryoc\..* is deprecated", category=DeprecationWarning)
  ```

Builds and tests that treat warnings as errors, such as `-D warnings` in Rust
or `-W error` in Python, fail until you allow these warnings or migrate.
