#!/usr/bin/env python3
"""Run SDK tests against the production graph with one upstream fixture correction."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared_directory", type=Path)
    args = parser.parse_args()
    source = args.prepared_directory.resolve()
    original = source / "sdk/internal/internal_workers_test.go"
    patch = Path(__file__).with_name("patches") / "sdk-test-fixture-rate.patch"
    with tempfile.TemporaryDirectory(prefix="temporal-sdk-test-overlay-") as temporary:
        overlay_root = Path(temporary)
        changed = overlay_root / "internal/internal_workers_test.go"
        changed.parent.mkdir()
        shutil.copyfile(original, changed)
        subprocess.run(["git", "apply", "--check", str(patch)], cwd=overlay_root, check=True)
        subprocess.run(["git", "apply", str(patch)], cwd=overlay_root, check=True)
        overlay = overlay_root / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(original): str(changed)}}) + "\n")
        print("Test-only overlay SHA256: " + hashlib.sha256(patch.read_bytes()).hexdigest(), flush=True)
        subprocess.run([
            "go", "test", "-overlay=" + str(overlay), "-mod=readonly", "-race", "-count=1",
            "go.temporal.io/sdk/...",
        ], cwd=source / "server", check=True,
            env={**os.environ, "GOTOOLCHAIN": "go1.26.11"})


if __name__ == "__main__":
    main()
