"""Build an optional macOS delta from the last signed personal release."""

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
from publish_cnb_release import PublishError, sha256, update_metadata, update_public_key, version


# Keep the framing and resource limits in sync with MacDelta.cpp.
MAGIC = b"MFDLT01\n"
MAX_FILE = 128 << 20
MAX_DELTA = 64 << 20


def previous_version(tags, number):
    candidates = [t.removeprefix("personal-v") for t in tags if t.startswith("personal-v")]
    return max((v for v in candidates if version("v" + v) < version("v" + number)),
               key=lambda v: version("v" + v), default=None)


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
            entries[path] = (file, item.mode & 0o777)
    if not {"Contents/Info.plist", "Contents/MacOS/Muffin"} <= entries.keys():
        raise PublishError("Incomplete Muffin bundle")
    return entries


def make_delta(old_archive, new_archive, previous, number, output):
    if version("v" + previous) >= version("v" + number):
        raise PublishError("Delta must advance the installed version")
    with tempfile.TemporaryDirectory() as tmp:
        old_dir, new_dir = Path(tmp) / "old", Path(tmp) / "new"
        old_dir.mkdir()
        new_dir.mkdir()
        old = unpack(old_archive, old_dir)
        new = unpack(new_archive, new_dir)
        records = []
        frames = bytearray()
        for path, (file, mode) in sorted(new.items()):
            entry = {"path": path, "size": file.stat().st_size, "mode": mode,
                     "sha256": sha256(file), "patchSize": 0}
            ref = old[path][0] if path in old else None
            if ref is not None:
                entry["baseSha256"] = sha256(ref)
            if entry.get("baseSha256") != entry["sha256"]:
                prefix = [f"--patch-from={ref}"] if ref and ref.stat().st_size else []
                patch = subprocess.check_output(["zstd", "-q", "-9", "-c", *prefix, file])
                if len(frames) + len(patch) > MAX_DELTA:
                    return False
                decoded = subprocess.check_output(["zstd", "-q", "-d", "-c", "--long=28", *prefix], input=patch)
                if hashlib.sha256(decoded).hexdigest() != entry["sha256"]:
                    raise PublishError("macOS delta failed round-trip verification")
                entry["patchSize"] = len(patch)
                frames.extend(patch)
            records.append(entry)
        header = json.dumps({"fromVersion": previous, "version": number, "files": records},
                            separators=(",", ":")).encode()
        size = len(MAGIC) + 4 + len(header) + len(frames)
        if len(header) > 1 << 20 or size > MAX_DELTA or size >= new_archive.stat().st_size:
            return False
        with output.open("xb") as target:
            target.write(MAGIC + struct.pack(">I", len(header)) + header)
            target.write(frames)
        return True


def generate(directory, tags, number, destination):
    previous = previous_version(tags, number)
    if not previous:
        print("No earlier personal release; publishing full packages only")
        return
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / archive_name(previous)
        manifest = archive.with_name(f"Muffin-v{previous}-macos-arm64.update.json")
        subprocess.run(["gh", "release", "download", "personal-v" + previous, "--repo", "hinextxx/Muffin",
                        "--dir", tmp, "-p", archive.name, "-p", manifest.name], check=True, timeout=300)
        verify_previous(archive, manifest, previous, ROOT / "resources/personal-update-public-key.txt")
        output = destination / delta_name(previous, number)
        if make_delta(archive, directory / archive_name(number), previous, number, output):
            print("Verified", output.name, output.stat().st_size, "bytes")
        else:
            print("Delta would not reduce the download within supported limits")


if __name__ == "__main__":
    generate(Path(sys.argv[1]), Path(sys.argv[2]).read_text().splitlines(),
             (ROOT / "personal-version.txt").read_text().strip(), Path(sys.argv[3]))
