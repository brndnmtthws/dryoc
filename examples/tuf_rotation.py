# /// script
# requires-python = ">=3.11"
# dependencies = ["tuf==7.0.1", "securesystemslib==1.6.0", "cryptography>=48,<50"]
# ///
"""From the repo root: uv run --with ./python examples/tuf_rotation.py"""

import hashlib
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from securesystemslib.signer import Signature, SSlibKey
from tuf.api import exceptions
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface

from dryoc import sign
from dryoc.sign import mldsa65

ROLES = ("root", "targets", "snapshot", "timestamp")
BASE = "https://example.invalid/"


def public_key(key):
    raw = bytes(key.verify_key)
    cls = MLDSA65PublicKey if isinstance(key, mldsa65.SigningKey) else Ed25519PublicKey
    return SSlibKey.from_crypto(cls.from_public_bytes(raw))


def signed(payload, *keys):
    metadata = Metadata(payload)
    for key in keys:
        message = metadata.signed_bytes
        if isinstance(key, mldsa65.SigningKey):
            # TAP 21 v1, pure ML-DSA with empty context over the framed digest.
            message = b"tuf\x01" + hashlib.sha512(message).digest()
        keyid = public_key(key).keyid
        metadata.signatures[keyid] = Signature(keyid, key.sign(message).hex())
    return metadata.to_bytes()


def root(version, expires, keys):
    payload = Root(version=version, expires=expires, consistent_snapshot=False)
    for role, key in keys.items():
        payload.add_key(public_key(key), role)
    return payload


class Repository(FetcherInterface):
    """Substitute for the network. Updater handles all metadata verification."""

    def __init__(self):
        self.files = {}

    def _fetch(self, url):
        name = url.removeprefix(BASE)
        if name not in self.files:
            raise exceptions.DownloadHTTPError(name, 404)
        return iter([self.files[name]])

    def release(self, version, expires, keys):
        artifact = f"Release {version}\n".encode()
        target = TargetFile.from_data("release", artifact, ["sha256"])
        targets = signed(
            Targets(version=version, expires=expires, targets={"release": target}), keys["targets"]
        )
        snapshot = signed(
            Snapshot(
                version=version,
                expires=expires,
                meta={"targets.json": MetaFile.from_data(version, targets, ["sha256"])},
            ),
            keys["snapshot"],
        )
        timestamp = signed(
            Timestamp(
                version=version,
                expires=expires,
                snapshot_meta=MetaFile.from_data(version, snapshot, ["sha256"]),
            ),
            keys["timestamp"],
        )
        self.files.update(
            {
                "release": artifact,
                "targets.json": targets,
                "snapshot.json": snapshot,
                "timestamp.json": timestamp,
            }
        )
        return artifact


class Rotation(unittest.TestCase):
    def setUp(self):
        self.cache = self.enterContext(TemporaryDirectory())
        self.repo = Repository()
        self.expires = datetime.now(UTC) + timedelta(days=1)
        self.old = {role: sign.SigningKey.generate() for role in ROLES}
        self.new = {role: mldsa65.SigningKey.generate() for role in ROLES}

        # Provision v1 through a trusted channel once. Later runs use the cache.
        bootstrap = signed(root(1, self.expires, self.old), self.old["root"])
        first = self.repo.release(1, self.expires, self.old)
        self.assertEqual(self.fetch_release(bootstrap), first)
        self.v2 = root(2, self.expires, self.new)

    def fetch_release(self, bootstrap=None):
        client = Updater(
            self.cache,
            BASE,
            target_dir=self.cache,
            target_base_url=BASE,
            fetcher=self.repo,
            bootstrap=bootstrap,
        )
        client.refresh()
        target = client.get_targetinfo("release")
        self.assertIsNotNone(target)
        return Path(client.download_target(target)).read_bytes()

    def rotate(self):
        self.repo.files["2.root.json"] = signed(self.v2, self.old["root"], self.new["root"])
        release = self.repo.release(2, self.expires, self.new)
        self.assertEqual(self.fetch_release(), release)

    def test_cutoff(self):
        self.rotate()
        # A newer, entirely Ed25519-signed release cannot revive retired keys.
        self.repo.release(3, self.expires, self.old)
        with self.assertRaises(exceptions.UnsignedMetadataError):
            self.fetch_release()
        # Even valid new snapshot/timestamp signatures cannot bless old targets.
        self.repo.release(3, self.expires, self.new | {"targets": self.old["targets"]})
        with self.assertRaises(exceptions.UnsignedMetadataError):
            self.fetch_release()

    def assert_root_rejected(self, candidate):
        root_file = Path(self.cache, "root.json")
        trusted = root_file.read_bytes()
        self.repo.files["2.root.json"] = candidate
        with self.assertRaises(exceptions.UnsignedMetadataError):
            self.fetch_release()
        # Timestamp verification can raise the same error after installing a root.
        self.assertEqual(root_file.read_bytes(), trusted)

    def test_transition_requires_both_root_roles(self):
        for signer in (self.old["root"], self.new["root"]):
            with self.subTest(scheme=public_key(signer).scheme):
                self.assert_root_rejected(signed(self.v2, signer))

    def test_substituted_targets_key(self):
        approved = Metadata.from_bytes(signed(self.v2, self.old["root"], self.new["root"]))
        substitute = root(2, self.expires, self.new | {"targets": mldsa65.SigningKey.generate()})
        self.assert_root_rejected(Metadata(substitute, approved.signatures).to_bytes())

    def test_tampered_artifact(self):
        self.rotate()
        self.repo.files["release"] = b"Release X\n"
        with self.assertRaises(exceptions.LengthOrHashMismatchError):
            self.fetch_release()

    def test_replayed_root(self):
        self.rotate()
        self.repo.files["3.root.json"] = self.repo.files["2.root.json"]
        with self.assertRaises(exceptions.BadVersionNumberError):
            self.fetch_release()

    def test_replayed_release(self):
        self.rotate()
        replay = self.repo.files.copy()
        third = self.repo.release(3, self.expires, self.new)
        self.assertEqual(self.fetch_release(), third)
        self.repo.files = replay
        with self.assertRaises(exceptions.BadVersionNumberError):
            self.fetch_release()


if __name__ == "__main__":
    unittest.main(verbosity=2)
