"""Build direct macOS deltas from recent signed personal releases."""

import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from personal_build import ROOT
from publish_cnb_release import (
    MAX_MAC_DELTAS, PublishError, mac_delta_limit, sha256, update_metadata, update_public_key, version,
)


# Keep the framing and resource limits in sync with MacDelta.cpp.
MAGIC = b"MFDLT01\n"
MAX_FILE = 128 << 20


def previous_versions(tags, number):
    # GitHub filters drafts and prereleases. Order stable personal tags numerically, not by API order.
    target = version("v" + number)
    releases = {}
    for tag in tags:
        if not tag.startswith("personal-v"):
            continue
        try:
            parsed = version(tag.removeprefix("personal-"))
        except PublishError:
            continue
        if parsed >= target:
            raise PublishError("A newer or equal personal version has already been published")
        releases[parsed] = tag.removeprefix("personal-v")
    return [releases[v] for v in sorted(releases, reverse=True)[:MAX_MAC_DELTAS]]


def archive_name(number):
    return f"Muffin-v{number}-macos-arm64.tar.gz"


def delta_name(previous, number):
    return f"Muffin-v{number}-macos-arm64-from-v{previous}.delta"


def verify_previous(archive, manifest, previous, public):
    envelope = json.loads(manifest.read_bytes())
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature = base64.b64decode(envelope["signature"], validate=True)
    update_public_key(public).verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    metadata = json.loads(payload)
    metadata.pop("delta", None)
    metadata.pop("deltas", None)
    if metadata != update_metadata(archive, "v" + previous, "arm64"):
        raise PublishError("Previous macOS archive does not match its signed manifest")


def unpack(archive, directory):
    """Only materialize regular app files. Never extract links or use a tar path directly."""
    entries = {}
    total = 0
    with tarfile.open(archive, "r|gz") as source:
        for item in source:
            name = item.name.removeprefix("./")
            if not name.startswith("Muffin.app/"):
                continue
            path = name.removeprefix("Muffin.app/")
            parts = path.split("/")
            if any(part in ("", ".", "..") or not re.fullmatch(r"[a-zA-Z0-9_@.+ -]+", part) for part in parts):
                raise PublishError("Unsupported app path")
            if item.isdir() or parts[-1].startswith("._"):  # AppleDouble metadata
                continue
            total += item.size
            if (not item.isfile() or not path.startswith("Contents/") or path in entries or item.size > MAX_FILE
                    or item.mode & 0o7002 or not item.mode & 0o400
                    or total > 1 << 30 or len(entries) >= 4096):
                raise PublishError("Unsupported macOS bundle layout")
            file = directory / str(len(entries))
            with source.extractfile(item) as stream:
                file.write_bytes(stream.read())
            entries[path] = (file, item.mode & 0o777, sha256(file))
    if not {"Contents/Info.plist", "Contents/MacOS/Muffin"} <= entries.keys():
        raise PublishError("Incomplete Muffin bundle")
    return entries


def make_delta(old, new, previous, number, output, limit):
    if version("v" + previous) >= version("v" + number):
        raise PublishError("Delta must advance the installed version")
    records = []
    frames = bytearray()
    for path, (file, mode, digest) in sorted(new.items()):
        entry = {"path": path, "size": file.stat().st_size, "mode": mode, "sha256": digest, "patchSize": 0}
        ref, _, base_digest = old.get(path, (None, None, None))
        if ref is not None:
            entry["baseSha256"] = base_digest
        if base_digest != digest:
            prefix = [f"--patch-from={ref}"] if ref and ref.stat().st_size else []
            patch = subprocess.check_output(["zstd", "-q", "-9", "-c", *prefix, file])
            if len(frames) + len(patch) > limit:
                return False
            decoded = subprocess.check_output(["zstd", "-q", "-d", "-c", "--long=28", *prefix], input=patch)
            if hashlib.sha256(decoded).hexdigest() != digest:
                raise PublishError("macOS delta failed round-trip verification")
            entry["patchSize"] = len(patch)
            frames.extend(patch)
        records.append(entry)
    header = json.dumps({"fromVersion": previous, "version": number, "files": records},
                        separators=(",", ":")).encode()
    size = len(MAGIC) + 4 + len(header) + len(frames)
    if len(header) > 1 << 20 or size > limit:
        return False
    with output.open("xb") as target:
        target.write(MAGIC + struct.pack(">I", len(header)) + header)
        target.write(frames)
    return True


def download_previous(previous, directory):
    archive = directory / archive_name(previous)
    manifest = directory / f"Muffin-v{previous}-macos-arm64.update.json"
    subprocess.run(["gh", "release", "download", "personal-v" + previous, "--repo", "hinextxx/Muffin",
                    "--dir", directory, "-p", archive.name, "-p", manifest.name], check=True, timeout=300)
    return archive, manifest


def generate(directory, tags, number, destination, public=ROOT / "resources/personal-update-public-key.txt"):
    versions = previous_versions(tags, number)
    if not versions:
        print("No earlier personal release; publishing full packages only")
        return
    archive = directory / archive_name(number)
    limit = mac_delta_limit(archive.stat().st_size)
    # Unpack and hash the target once. Keep only one source release on disk at a time.
    with tempfile.TemporaryDirectory() as tmp:
        new = unpack(archive, Path(tmp))
        for previous in versions:
            try:
                with tempfile.TemporaryDirectory(dir=destination) as work:
                    base, manifest = download_previous(previous, Path(work))
                    verify_previous(base, manifest, previous, public)
                    old = unpack(base, Path(work))
                    patch = Path(work) / delta_name(previous, number)
                    if not make_delta(old, new, previous, number, patch, limit):
                        print(f"Skipping delta from {previous} over {limit} bytes or header limit")
                        continue
                    # Publish only complete, round-trip verified patches to the signing step.
                    output = patch.rename(destination / patch.name)
                    print("Verified", output.name, output.stat().st_size, "bytes")
            except Exception as error:
                # One unavailable or invalid historical release must not discard other deltas.
                print(f"::warning::Skipping macOS delta from {previous} ({type(error).__name__})")


if __name__ == "__main__":
    generate(Path(sys.argv[1]), Path(sys.argv[2]).read_text().splitlines(),
             (ROOT / "personal-version.txt").read_text().strip(), Path(sys.argv[3]))
