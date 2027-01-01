# Migrating to post-quantum cryptography

Start with the public-key cryptography you already depend on. Switch to
post-quantum options through existing protocols where you can, and plan for
another transition when requirements change.

## Prioritize by exposure, not headlines

Inventory your keys, certificates, stored ciphertext, protocols, libraries,
and vendors. Start with two risks:

1. **Data that must stay private for years.** An attacker can record traffic
   today and decrypt it later if its public-key protection breaks.
   Re-encrypting data does not protect ciphertext someone already copied.
2. **Signing roots that are hard to replace.** Firmware and embedded trust
   stores may outlive their algorithms. Check whether deployed verifiers can
   accept new keys and signatures before you commit to a replacement.

For established protocols, follow their own migration guidance (for example,
[NCSC's TLS recommendations](https://www.ncsc.gov.uk/blogs/post-quantum-updates-to-our-tls-guidance)).
This transition is mainly about public-key cryptography; keep using strong
symmetric encryption and follow its nonce rules.

## NIST transition dates

NIST's [transition timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines)
supersedes the statuses and dates in SP 800-131A and NIST IR 8547. This
summary reflects its December 30, 2026 update. NIST recommends **ML-DSA-65**
and **ML-KEM-768** as the default parameter sets for ML-DSA and ML-KEM. Both
are available in Rust and Python.

- **Ed25519:** NIST has [deprecated signing and verification](https://csrc.nist.gov/projects/crypto-transitions/timelines#cas-sig).
  Starting **January 1, 2028**, NIST disallows new standalone Ed25519
  signatures and limits verification to legacy use: the algorithm, curve
  and key must have been acceptable or deprecated when the signature was
  made. If your protocol allows ML-DSA-65, upgrade verifiers and
  [rotate signing keys](#rotating-a-release-signing-root) before the cutoff.
- **Dual signatures:** After the cutoff, Ed25519 can still be one component
  if at least one other algorithm is approved for signature generation.
  Follow the protocol's verification rules. In the TUF rotation below,
  accepting either signature alone would bypass one of the root policies.
- **X25519:** `DryocBox` and `kx` rely on X25519 alone for key agreement.
  NIST's [FIPS 140-3 guidance](https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf)
  (IG C.K) says X25519 is not approved for key agreement because it does not
  comply with SP 800-56A, and the [timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines#cas-ke)
  disallows new key establishment that does not conform to it. The 2028 cutoff
  for curves such as P-256 is not a grace period for X25519.
  [Choose a migration path](PUBLIC_KEY_APIS.md#choosing-a-migration) that
  preserves the authentication your application needs.
- **X-Wing:** NIST allows X25519 inside an approved ML-KEM hybrid, but the same
  guidance (IG D.S, December 3, 2026) says X-Wing cannot yet qualify. NIST's
  key-generation standard, SP 800-133, does not cover the way X-Wing expands
  its seed into key pairs. This also applies to `DryocSealedBox`, which uses
  X-Wing. The guidance describes a gap in approval, not an attack on X-Wing.
  If your policy requires NIST-approved key establishment, use ML-KEM-768 and
  read the [compliance limits](#security-and-compliance-boundaries).

Since 2.2, dryoc [deprecates creating new data](PUBLIC_KEY_APIS.md#deprecated-in-22)
with Ed25519 or X25519 alone. It keeps those APIs for libsodium compatibility
and leaves enforcement to applications. Check the timeline or its [JSON catalog](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json)
for updates if your system follows NIST policy.

## Where dryoc fits

- **Recipient encryption:** [`DryocSealedBox`](src/dryocsealedbox.rs) in Rust
  and `dryoc.sealedbox.SealedBox` in Python use dryoc's fixed HPKE profile. It
  adds 1,136 bytes per message, does not authenticate the sender, and is not
  interchangeable with libsodium's `crypto_box_seal` or
  `dryoc.box.SealedBox` in Python. Use the same key type and format at both
  ends.
- **Key establishment:** [`kem`](src/kem.rs) defaults to X-Wing, a hybrid of
  ML-KEM-768 and X25519. Use ML-KEM-768 alone for protocols that specify it.
  A KEM establishes a shared secret; it does not encrypt the message or
  authenticate the sender. X-Wing hedges across its two components under the
  construction's assumptions. X25519 alone does not protect against quantum
  attacks if ML-KEM-768 fails. Both KEMs are also available in Python.
- **Signatures:** For new applications, prefer [`sign::mldsa65`](src/sign/mldsa.rs)
  when the protocol allows it. [`sign::mldsa87`](src/sign/mldsa.rs) and the
  hash-based [`slh_dsa::shake_128s`](src/slh_dsa/shake_128s.rs) are also
  available. Python exposes
  [the same post-quantum schemes](python/README.md#post-quantum-signatures).
  Whether you are changing algorithms or not, verifiers need a trusted way
  to obtain the correct verification key.

See the [public-key API inventory](PUBLIC_KEY_APIS.md) for sender authentication
and key trust across Rust Classic, Rustaceous and Python.

## Rotating a release-signing root

Run the [TUF rotation example](examples/tuf_rotation.py) from the repository
root. It builds the local Python bindings and installs example-only verifier
dependencies. The repository and artifacts used by the tests stay local.

```sh
uv run --with ./python examples/tuf_rotation.py
```

1. Provision the client with trusted root v1. Each of the four top-level roles
   has its own Ed25519 key. The client verifies the first release through
   timestamp, snapshot and targets metadata, then checks the artifact's length
   and hash.
2. Generate independent ML-DSA-65 keys. Root v2 names only those keys. Sign
   that root with both the v1 and v2 root keys. TUF requires the next sequential
   root version and sufficient signatures under **both** root policies. A
   self-signed replacement cannot introduce itself.
3. Publish the next release with the new keys. The stock Python TUF updater
   resumes from its persisted state, accepts the transition and verifies the
   release. The example exercises old-key signatures, a substituted targets
   key, changed artifact bytes, and replay of root and release metadata.

The example requires one signature per role. Compromising its single v1 root
key is enough to authorize a replacement root. Root v2 retires every old key,
but the cutoff takes effect **when a client installs v2**. TUF does not impose
a global cutoff date or prevent an authorized publisher from approving old
artifact bytes under fresh metadata. Protect the client's persisted trust state
against rollback.
Ship v2 as the trust anchor in new installations and factory-reset images.
A client that starts from v1 still relies on the old Ed25519 root key.
See the [TUF update procedure](https://theupdateframework.github.io/specification/latest/#detailed-client-workflow).

The initial client already implements ML-DSA verification even though its trust
anchor is Ed25519. Deploy that capability to Ed25519-only clients through a
trusted software update before rotation. A fixed verifier needs a separate
trusted replacement path.

The example follows [TAP 21 v1](https://github.com/theupdateframework/taps/blob/master/tap21.md).
Using ML-DSA-65 with an empty context, dryoc signs `b"tuf\x01"` followed by
the SHA-512 digest of the canonical JSON for the metadata's `signed` field.
The stock Python TUF updater verifies the signature.

**Recovery depends on which role was compromised.** An intact root threshold
can revoke a compromised targets key and authorize a replacement. If an
attacker controls the old root threshold, they can authorize their own new
root and satisfy its new threshold too. A client still trusting that old root
needs an independently authenticated trust anchor or recovery channel.

## Designing for safe migration

- **Generate a fresh X-Wing key pair.** Both classical secret keys and
  X-Wing seeds are 32 bytes. Importing a classical secret as an X-Wing seed
  couples the two keys. Distribute the new public key through a trusted
  channel and keep the classical key under its own ID for retained records.
- **Version stored data and keys.** `DryocSealedBox` has no suite identifier.
  Record the format version and key ID in your application. If you use a
  protocol with negotiation, use its authenticated negotiation and enforce
  a minimum acceptable version. Don't fall back to weaker cryptography
  just because decryption or verification failed.
- **Budget and test.** Check packet and storage limits, memory, and signing
  latency. Test writing new formats, reading retained data, and rotating
  keys. Set a cutoff for accepting older formats wherever compatibility
  allows, and retire old keys when nothing still depends on them.

See also the [NCSC guide to cryptographic agility](https://www.ncsc.gov.uk/blogs/cryptographic-agility-part-of-your-pqc-migration).

## Security and compliance boundaries

dryoc has not undergone a third-party security audit. Implementing a NIST
algorithm is not FIPS module validation or CNSA product compliance. If you
have a compliance requirement, check the exact profile, parameter set, and
validation status of the product you intend to deploy.

## Research context: December 2026

On November 30, [Anthropic published lattice cryptanalysis research](https://github.com/anthropics/formal-math/tree/main/lattices).
The advance is theoretical: at deployed ML-KEM and ML-DSA parameters, the
attack requires vastly more computation than previously known attacks
that are themselves impractical ([CIRG assessment](https://cirg.org/statements/1/),
[NCSC statement](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research)).
[NIST still recommends deploying its post-quantum standards](https://csrc.nist.gov/projects/post-quantum-cryptography).
On December 2, [NSA urged U.S. National Security Systems to accelerate migration](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
The [joint U.S. statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
said that recent AI advances do not present an immediate, widespread threat
to the cryptography in use.
