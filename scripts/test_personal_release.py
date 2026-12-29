"""Offline tests for personal builds. No publication credentials or network."""

import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec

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

    def test_unexpected_or_missing_package(self):
        extra = self.assets / "unrelated.zip"
        extra.write_bytes(b"extra")
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG, self.public)
        extra.unlink()
        (self.assets / f"Muffin-v{NUMBER}-linux-x64.tar.gz").unlink()
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG, self.public)

    def test_test_key_cannot_sign_a_real_release(self):
        self.assertNotEqual(update_public_key(PUBLIC_KEY), update_public_key(PUBLIC_KEY.with_name("update-public-key.txt")))
        with self.assertRaises(PublishError):
            prepare(self.assets, NUMBER, TAG)
        self.assertEqual(len(list(self.assets.iterdir())), 9)


if __name__ == "__main__":
    unittest.main()
