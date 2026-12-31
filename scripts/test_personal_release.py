"""Offline tests for personal builds. No publication credentials or network."""

import base64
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

from cryptography.hazmat.primitives.asymmetric import ec

from macos_delta import MAGIC, archive_name, delta_name, make_delta, previous_version, verify_previous
from personal_build import plan
from personal_release import PUBLIC_KEY, check_version, package_names, prepare
from publish_cnb_release import PublishError, update_public_key, verify_packages


NUMBER = "0.7.2101"
TAG = "personal-v" + NUMBER


class PersonalReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.assets = Path(tmp.name) / "packages"
        self.assets.mkdir()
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
        previous = previous_version(["v1.0.0", "personal-v0.7.99", "personal-v0.7.100"], NUMBER)
        self.assertEqual(previous, "0.7.100")
        delta = self.assets.parent / delta_name(previous, NUMBER)
        archive = self.assets / archive_name(NUMBER)
        old = self.assets.parent / archive_name(previous)
        exe = os.urandom(16384)

        def bundle(out, items):
            with tarfile.open(out, "w:gz") as tar:
                for name, data in items.items():
                    info = tarfile.TarInfo("./Muffin.app/Contents/" + name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))

        bundle(old, {"MacOS/Muffin": exe, "Info.plist": b"same", "removed": b"old"})
        bundle(archive, {"MacOS/Muffin": exe + b"change", "Info.plist": b"same", "added": b"new"})
        self.assertTrue(make_delta(old, archive, previous, NUMBER, delta))
        data = delta.read_bytes()
        self.assertTrue(data.startswith(MAGIC))
        length, = struct.unpack_from(">I", data, len(MAGIC))
        records = json.loads(data[12:12 + length])["files"]
        self.assertEqual([r["path"] for r in records], ["Contents/Info.plist", "Contents/MacOS/Muffin",
                                                       "Contents/added"])
        self.assertEqual(records[0]["patchSize"], 0)
        self.assertEqual(records[1]["baseSha256"], hashlib.sha256(exe).hexdigest())
        self.assertNotIn("baseSha256", records[2])
        prepare(self.assets, NUMBER, TAG, self.public, delta=delta, previous=previous)
        files = {p.name: p for p in self.assets.iterdir()}
        manifest = files[f"Muffin-v{NUMBER}-macos-arm64.update.json"]
        verify_previous(archive, manifest, NUMBER, self.public)
        meta = json.loads(base64.b64decode(json.loads(manifest.read_bytes())["payload"]))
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
        bundle(archive, {"Info.plist": b"ok", "MacOS/Muffin": b"tiny"})
        self.assertFalse(make_delta(old, archive, previous, NUMBER, self.assets / "tiny.delta"))
        bundle(archive, {"Info.plist": b"ok", "MacOS/Muffin": exe, "../escape": b"bad"})
        with self.assertRaises(PublishError):
            make_delta(old, archive, previous, NUMBER, self.assets / "bad.delta")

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
        previous = "0.7.2100"
        root = self.assets.parent
        common = os.urandom(32768)
        old, new = root / archive_name(previous), self.assets / archive_name(NUMBER)
        for version, archive in [(previous, old), (NUMBER, new)]:
            bundle = root / version / "Muffin.app"
            resources = bundle / "Contents/Resources"
            resources.mkdir(parents=True)
            (resources / "common").write_bytes(common)
            (resources / "modified").write_bytes(common + version.encode())
            (resources / ("added" if version == NUMBER else "removed")).write_bytes(b"resource")
            subprocess.run([native, "--make-bundle", bundle, version], check=True)
            with tarfile.open(archive, "w:gz") as target:
                target.add(bundle, "./Muffin.app")
        delta = root / delta_name(previous, NUMBER)
        self.assertTrue(make_delta(old, new, previous, NUMBER, delta))
        prepare(self.assets, NUMBER, TAG, self.public, delta=delta, previous=previous)
        manifest = self.assets / f"Muffin-v{NUMBER}-macos-arm64.update.json"
        installed = root / previous / "Muffin.app"
        command = [native, "--check-delta", installed, previous, NUMBER, manifest, self.public, str(new.stat().st_size)]
        subprocess.run(command, check=True)
        base = installed / "Contents/Resources/modified"
        self.assertEqual(base.read_bytes(), common + previous.encode())
        base.write_bytes(b"wrong base")
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"verify, reconstruct and probe", result.stderr)

    def test_test_key_cannot_sign_a_real_release(self):
        self.assertNotEqual(update_public_key(PUBLIC_KEY), update_public_key(PUBLIC_KEY.with_name("update-public-key.txt")))
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG)
        self.assertEqual(len(list(self.assets.iterdir())), 9)


if __name__ == "__main__":
    unittest.main()
