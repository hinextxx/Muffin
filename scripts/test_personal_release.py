"""Offline tests for personal builds. No publication credentials or network."""

import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from macos_delta import MAGIC, archive_name, delta_name, generate, previous_versions, verify_previous
from personal_build import plan
from personal_release import PUBLIC_KEY, check_version, package_names, prepare
from publish_cnb_release import (
    PublishError, mac_delta_limit, sign_macos_package, signing_key, update_public_key, verify_packages,
)


NUMBER = "0.7.2101"
TAG = "personal-v" + NUMBER
BASES = ["0.7.2100", "0.7.2099", "0.7.1024", "0.7.100", "0.7.99"]
SIXTH = "0.7.7"


def bundle(out, items):
    with tarfile.open(out, "w:gz") as tar:
        for name, data in items.items():
            info = tarfile.TarInfo("./Muffin.app/Contents/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


class PersonalReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.assets = Path(tmp.name) / "packages"
        self.assets.mkdir()
        self.deltas = self.assets.parent / "deltas"
        self.deltas.mkdir()
        self.manifest = self.assets / f"Muffin-v{NUMBER}-macos-arm64.update.json"
        for name in package_names(NUMBER):
            (self.assets / name).write_bytes(name.encode())
        self.public = self.assets.parent / "test-key.txt"
        numbers = ec.generate_private_key(ec.SECP256R1()).private_numbers()
        xy = numbers.public_numbers.x.to_bytes(32, "big") + numbers.public_numbers.y.to_bytes(32, "big")
        self.public.write_text((b"ECS1" + (32).to_bytes(4, "little") + xy).hex())
        blob = b"ECS2" + (32).to_bytes(4, "little") + xy + numbers.private_value.to_bytes(32, "big")
        env = patch.dict("os.environ", MUFFIN_UPDATE_SIGNING_KEY=base64.b64encode(blob).decode())
        env.start()
        self.addCleanup(env.stop)

    def sign_base(self, previous):
        archive = self.assets.parent / archive_name(previous)
        sign_macos_package({archive.name: archive}, "v" + previous, self.public)

    def generate_deltas(self, tags):
        # Only replace the GitHub transport. Historical manifests are verified with the test key.
        def local(previous, directory):
            root = self.assets.parent
            return root / archive_name(previous), root / f"Muffin-v{previous}-macos-arm64.update.json"

        with patch("macos_delta.download_previous", side_effect=local) as fetch:
            generate(self.assets, tags, NUMBER, self.deltas, self.public)
        return [call.args[0] for call in fetch.call_args_list]

    def publish(self, tags):
        prepare(self.assets, NUMBER, TAG, self.public, delta_dir=self.deltas, previous_tags=tags)
        return json.loads(base64.b64decode(json.loads(self.manifest.read_bytes())["payload"]))

    def test_platforms_and_version(self):
        platforms = {"windows-arm64", "windows-x64", "macos-arm64", "linux-x64"}
        self.assertEqual({p["artifact-suffix"] for p in plan("all", NUMBER, TAG)}, platforms)
        for platform in platforms:
            self.assertEqual(plan(platform, NUMBER)[0]["artifact-suffix"], platform)
            with self.assertRaises(ValueError):
                plan(platform, NUMBER, TAG)
        for platform, number, tag in [("unknown", NUMBER, None), ("all", "0.7.65536", None),
                                      ("all", NUMBER, "v" + NUMBER), ("all", "0.7.2102", TAG)]:
            with self.assertRaises(ValueError):
                plan(platform, number, tag)

    def test_prevent_rollback(self):
        check_version(NUMBER, TAG, ["v0.7.21", "personal-v0.7.999"])
        for previous in [TAG, "personal-v0.7.2102", "personal-v0.8.1"]:
            with self.assertRaises(PublishError):
                check_version(NUMBER, TAG, [previous])

    def test_five_recent_releases(self):
        tags = ["v1.2.3", "personal-v0.8.0-rc.1", "personal-v0.7.99"]
        self.assertEqual(previous_versions([], NUMBER), [])
        tags.extend("personal-v" + v for v in reversed(BASES + [SIXTH]))
        self.assertEqual(previous_versions(tags, NUMBER), BASES)
        exe = os.urandom(16384)
        bundle(self.assets / archive_name(NUMBER), {"MacOS/Muffin": exe, "Info.plist": NUMBER.encode()})
        for v in BASES:
            bundle(self.assets.parent / archive_name(v), {"MacOS/Muffin": exe, "Info.plist": v.encode()})
            self.sign_base(v)
        self.assertEqual(self.generate_deltas(tags), BASES)
        meta = self.publish(tags)
        self.assertEqual([d["fromVersion"] for d in meta["deltas"]], BASES)
        self.assertEqual(meta["delta"], meta["deltas"][0])
        self.assertLess(self.manifest.stat().st_size, 16384)
        files = {p.name: p for p in self.assets.iterdir()}
        catalog = json.loads(files["muffin-update.json"].read_bytes())
        checksums = files["SHA256SUMS"].read_text()
        for v in BASES:
            name = delta_name(v, NUMBER)
            self.assertIn(name, [a["name"] for a in catalog["assets"]])
            self.assertIn(name, checksums)
            data = files[name].read_bytes()
            size, = struct.unpack_from(">I", data, len(MAGIC))
            header = json.loads(data[12:12 + size])
            self.assertEqual((header["fromVersion"], header["version"]), (v, NUMBER))
        verify_previous(files[archive_name(NUMBER)], self.manifest, NUMBER, self.public)
        files.pop(delta_name(BASES[-1], NUMBER))
        with self.assertRaises(PublishError):
            verify_packages(files, "v" + NUMBER, self.public)

    def test_bad_history_only_skips_affected_bases(self):
        tags = ["personal-v" + v for v in BASES + [SIXTH]]
        exe = os.urandom(8192)
        bundle(self.assets / archive_name(NUMBER), {"MacOS/Muffin": exe, "Info.plist": NUMBER.encode()})
        for v in BASES:
            if v == BASES[2]:
                continue  # Missing archive and manifest
            old = self.assets.parent / archive_name(v)
            bundle(old, {"MacOS/Muffin": os.urandom(8192) if v == BASES[3] else exe, "Info.plist": v.encode()})
            self.sign_base(v)
            if v == BASES[1]:
                old.write_bytes(b"changed after signing")
        # Don't let intentional errors appear as workflow warnings on GitHub.
        with redirect_stdout(io.StringIO()) as log:
            self.assertEqual(self.generate_deltas(tags), BASES)
        self.assertEqual(log.getvalue().count("::warning::"), 2)
        self.assertEqual([d["fromVersion"] for d in self.publish(tags)["deltas"]], [BASES[0], BASES[4]])

    def test_signing_rechecks_history_and_size(self):
        tags = ["personal-v" + v for v in BASES + [SIXTH]]
        (self.assets / archive_name(NUMBER)).write_bytes(b"x" * 100)
        self.assertEqual(mac_delta_limit(101), 70)
        self.assertEqual(mac_delta_limit(1 << 30), 64 << 20)
        bad = self.deltas / delta_name(SIXTH, NUMBER)
        bad.write_bytes(b"old")
        with self.assertRaises(PublishError):
            self.publish(tags)
        patch_file = bad.rename(self.deltas / delta_name(BASES[0], NUMBER))
        patch_file.write_bytes(b"p" * 71)
        with self.assertRaises(PublishError):
            self.publish(tags)
        patch_file.write_bytes(b"p" * 70)
        self.assertEqual(self.publish(tags)["deltas"][0]["size"], 70)

    def test_signatures_and_catalog(self):
        prepare(self.assets, NUMBER, TAG, self.public)
        files = {p.name: p for p in self.assets.iterdir()}
        self.assertEqual(len(files), 14)
        self.assertEqual(len(files["SHA256SUMS"].read_text().splitlines()), 13)
        obj = json.loads(files["muffin-update.json"].read_text())
        base = "https://github.com/hinextxx/Muffin/releases"
        self.assertEqual(obj["tag_name"], TAG)
        self.assertEqual(obj["html_url"], f"{base}/tag/{TAG}")
        self.assertEqual(len(obj["assets"]), 12)
        for asset in obj["assets"]:
            self.assertEqual(asset["browser_download_url"], f"{base}/download/{TAG}/{asset['name']}")
        verify_packages(files, "v" + NUMBER, self.public)
        files[f"Muffin-Setup-{NUMBER}-windows-arm64.exe"].write_bytes(b"changed")
        with self.assertRaises(PublishError):
            verify_packages(files, "v" + NUMBER, self.public)

    def test_signed_delta(self):
        previous = BASES[0]
        tags = ["personal-v" + previous]
        delta = self.deltas / delta_name(previous, NUMBER)
        archive = self.assets / archive_name(NUMBER)
        old = self.assets.parent / archive_name(previous)
        exe = os.urandom(16384)

        bundle(old, {"MacOS/Muffin": exe, "Info.plist": b"same", "removed": b"old"})
        self.sign_base(previous)
        bundle(archive, {"MacOS/Muffin": exe + b"change", "Info.plist": b"same", "added": b"new"})
        self.generate_deltas(tags)
        data = delta.read_bytes()
        self.assertTrue(data.startswith(MAGIC))
        length, = struct.unpack_from(">I", data, len(MAGIC))
        records = json.loads(data[12:12 + length])["files"]
        self.assertEqual([r["path"] for r in records], ["Contents/Info.plist", "Contents/MacOS/Muffin",
                                                       "Contents/added"])
        self.assertEqual(records[0]["patchSize"], 0)
        self.assertEqual(records[1]["baseSha256"], hashlib.sha256(exe).hexdigest())
        self.assertNotIn("baseSha256", records[2])
        meta = self.publish(tags)
        files = {p.name: p for p in self.assets.iterdir()}
        manifest = files[f"Muffin-v{NUMBER}-macos-arm64.update.json"]
        verify_previous(archive, manifest, NUMBER, self.public)
        self.assertEqual(meta["delta"], {"fromVersion": previous, "fileName": delta.name,
                                         "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        self.assertIn(delta.name, files["SHA256SUMS"].read_text())
        self.assertIn(delta.name, files["muffin-update.json"].read_text())
        files[delta.name].write_bytes(b"corrupt")
        with self.assertRaises(PublishError):
            verify_packages(files, "v" + NUMBER, self.public)
        archive.write_bytes(b"corrupt")
        with self.assertRaises(PublishError):
            verify_previous(archive, manifest, NUMBER, self.public)
        delta.unlink()
        bundle(archive, {"Info.plist": b"ok", "MacOS/Muffin": b"tiny"})
        self.generate_deltas(tags)
        self.assertFalse(delta.exists())
        bundle(archive, {"Info.plist": b"ok", "MacOS/Muffin": exe, "../escape": b"bad"})
        with self.assertRaises(PublishError):
            self.generate_deltas(tags)

    def test_unexpected_or_missing_package(self):
        extra = self.assets / "unrelated.zip"
        extra.write_bytes(b"extra")
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG, self.public)
        extra.unlink()
        (self.assets / f"Muffin-v{NUMBER}-linux-x64.tar.gz").unlink()
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG, self.public)

    @unittest.skipUnless(os.getenv("MUFFIN_MAC_UPDATE_TEST"), "requires the native macOS update test")
    def test_native_delta(self):
        native = os.environ["MUFFIN_MAC_UPDATE_TEST"]
        tags = ["personal-v" + v for v in BASES + [SIXTH]]
        root = self.assets.parent
        common = os.urandom(32768)
        new = self.assets / archive_name(NUMBER)
        for version in [NUMBER, *BASES]:
            archive = new if version == NUMBER else root / archive_name(version)
            bundle = root / version / "Muffin.app"
            resources = bundle / "Contents/Resources"
            resources.mkdir(parents=True)
            (resources / "common").write_bytes(common)
            (resources / "modified").write_bytes(common + version.encode())
            (resources / ("added" if version == NUMBER else "removed")).write_bytes(b"resource")
            subprocess.run([native, "--make-bundle", bundle, version], check=True)
            with tarfile.open(archive, "w:gz") as target:
                target.add(bundle, "./Muffin.app")
            if version != NUMBER:
                self.sign_base(version)
        self.assertEqual(self.generate_deltas(tags), BASES)
        meta = self.publish(tags)

        def command(v, mode="--check-delta"):
            return [native, mode, root / v / "Muffin.app", v, NUMBER, self.manifest, self.public, str(new.stat().st_size)]

        for v in BASES:
            subprocess.run(command(v), check=True)
            self.assertEqual((root / v / "Muffin.app/Contents/Resources/modified").read_bytes(), common + v.encode())
        subprocess.run(command(SIXTH, "--check-full-only"), check=True)
        base = root / BASES[-1] / "Muffin.app/Contents/Resources/modified"
        base.write_bytes(b"wrong base")
        result = subprocess.run(command(BASES[-1]), capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"verify, reconstruct and probe", result.stderr)

        # Sign alternate manifests with the isolated test key so validation reaches the selector.
        def resign(payload):
            data = json.dumps(payload).encode()
            signature = signing_key(self.public).sign(data, ec.ECDSA(hashes.SHA256()))
            self.manifest.write_text(json.dumps({"payload": base64.b64encode(data).decode(),
                                                 "signature": base64.b64encode(signature).decode()}))

        first = meta["delta"]
        sixth = dict(first, fromVersion=SIXTH, fileName=delta_name(SIXTH, NUMBER))
        for invalid in [[first, first], meta["deltas"] + [sixth], [dict(first, fileName="../bad.delta")],
                        [dict(first, size=mac_delta_limit(new.stat().st_size) + 1)], [dict(first, sha256="invalid")]]:
            resign(dict(meta, deltas=invalid))
            subprocess.run(command(BASES[0], "--check-full-only"), check=True)
        del meta["deltas"]
        resign(meta)
        subprocess.run(command(BASES[0]), check=True)
        subprocess.run(command(BASES[1], "--check-full-only"), check=True)

    def test_test_key_cannot_sign_a_real_release(self):
        self.assertNotEqual(update_public_key(PUBLIC_KEY), update_public_key(PUBLIC_KEY.with_name("update-public-key.txt")))
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG)
        self.assertEqual(len(list(self.assets.iterdir())), 9)


if __name__ == "__main__":
    unittest.main()
