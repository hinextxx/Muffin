"""Select the personal build matrix and validate the version before allocating runners."""

import json
import os
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def plan(platform, version, tag=None):
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
        raise ValueError("Expected X.Y.Z in personal-version.txt")
    if any(n > limit for n, limit in zip(map(int, version.split(".")), (255, 255, 65535))):
        raise ValueError("Version exceeds MSI limits")
    if tag is not None and (tag != f"personal-v{version}" or platform != "all"):
        raise ValueError("Releases require all platforms and a matching personal-vX.Y.Z tag")
    matrix = json.loads((ROOT / ".github/personal-platforms.json").read_text())
    if platform != "all":
        matrix = [entry for entry in matrix if entry["artifact-suffix"] == platform]
    if len(matrix) != (4 if platform == "all" else 1):
        raise ValueError("Invalid platform selection")
    return matrix


if __name__ == "__main__":
    version = (ROOT / "personal-version.txt").read_text().strip()
    tag = os.environ["GITHUB_REF_NAME"] if os.getenv("GITHUB_REF_TYPE") == "tag" else None
    builds = plan(os.getenv("PLATFORM", "all"), version, tag)
    print(f"version={version}")
    print(f"matrix={json.dumps(builds)}")
