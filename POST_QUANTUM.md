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

## Where dryoc fits

- **Recipient encryption:** [`DryocSealedBox`](src/dryocsealedbox.rs) in Rust
  and `dryoc.sealedbox.SealedBox` in Python use dryoc's fixed HPKE profile. It
  adds 1,136 bytes per message, does not authenticate the sender, and is not
  interchangeable with libsodium's `crypto_box_seal` or
  `dryoc.box.SealedBox` in Python. Use the same key type and format at both
  ends.
- **Key establishment:** [`kem`](src/kem.rs) provides X-Wing, a hybrid of
  ML-KEM-768 and X25519, and ML-KEM-768 alone for protocols that specify it.
  A KEM establishes a shared secret; it does not encrypt the message or
  authenticate the sender. X-Wing hedges across its two components under the
  construction's assumptions. X25519 alone does not protect against quantum
  attacks if ML-KEM-768 fails. Both KEMs are also available in Python.
- **Signatures:** [`sign`](src/sign.rs) and [`slh_dsa`](src/slh_dsa/mod.rs)
  document the available schemes and their tradeoffs. Python exposes
  [the same post-quantum schemes](python/README.md#post-quantum-signatures).
  Whether you are changing algorithms or not, verifiers need a trusted way
  to obtain the correct verification key.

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
