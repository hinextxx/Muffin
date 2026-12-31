"""Prepare the personal GitHub release offline, without contacting upstream."""

import os
from pathlib import Path
import shutil
import sys

from macos_delta import archive_name, delta_name, previous_versions
from personal_build import ROOT, plan
from publish_cnb_release import (
    PublishError, mac_delta_limit, release_catalog, sha256, sign_package, signing_key, verify_packages, write_catalog,
)

RELEASES = "https://github.com/hinextxx/Muffin/releases"
PUBLIC_KEY = ROOT / "resources/personal-update-public-key.txt"


def package_names(number):
    names = {
        f"Muffin-{number}-macos-arm64.dmg",
        f"Muffin-v{number}-macos-arm64.tar.gz",
        f"Muffin-v{number}-linux-x64.tar.gz",
    }
    for arch in ("x64", "arm64"):
        names.update({
            f"Muffin-v{number}-windows-{arch}.zip",
            f"Muffin-{number}-windows-{arch}.msi",
            f"Muffin-Setup-{number}-windows-{arch}.exe",
        })
    return names


def check_version(number, tag, previous_tags):
    plan("all", number, tag)
    return previous_versions(previous_tags, number)


def prepare(directory, number, tag, public_key=PUBLIC_KEY, *, delta_dir=None, previous_tags=()):
    previous = check_version(number, tag, previous_tags)
    files = {p.name: p for p in directory.iterdir()}
    if set(files) != package_names(number) or any(
        p.is_symlink() or not p.is_file() or not p.stat().st_size for p in files.values()
    ):
        raise PublishError("Expected exactly nine non-empty packages for this version")
    if delta_dir is not None:
        allowed = {delta_name(v, number) for v in previous}
        limit = mac_delta_limit(files[archive_name(number)].stat().st_size)
        deltas = list(delta_dir.iterdir())
        if any(p.name not in allowed or p.is_symlink() or not p.is_file() or not 0 < p.stat().st_size <= limit
               for p in deltas):
            raise PublishError("Invalid personal delta package")
        for delta in deltas:
            files[delta.name] = shutil.copyfile(delta, directory / delta.name)
    key = signing_key(public_key)
    build_tag = "v" + number
    for arch in ("x64", "arm64"):
        sign_package(files, f"Muffin-Setup-{number}-windows-{arch}", ".exe", build_tag, arch, key)
    sign_package(files, f"Muffin-{build_tag}-macos-arm64", ".tar.gz", build_tag, "arm64", key)
    verify_packages(files, build_tag, public_key)
    catalog = write_catalog(directory, release_catalog(files, tag, RELEASES))
    files[catalog.name] = catalog
    (directory / "SHA256SUMS").write_text(
        "".join(f"{sha256(path)}  {name}\n" for name, path in sorted(files.items())), encoding="ascii"
    )


if __name__ == "__main__":
    number = (ROOT / "personal-version.txt").read_text().strip()
    tag = os.environ["GITHUB_REF_NAME"]
    tags = Path(sys.argv[2]).read_text().splitlines()
    delta_dir = os.environ.get("MAC_DELTA_DIR")
    prepare(Path(sys.argv[1]), number, tag, previous_tags=tags, delta_dir=Path(delta_dir) if delta_dir else None)
