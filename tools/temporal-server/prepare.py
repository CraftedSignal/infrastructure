#!/usr/bin/env python3
"""Prepare pinned Temporal sources and apply the reviewed runtime fixes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


SOURCES = {
    "server": {
        "url": "https://github.com/temporalio/temporal.git",
        "tag": "v1.32.2",
        "commit": "6d085822273f4336796e6959c73ab1d14a23eb77",
        "patch": "server-v1.32.2.patch",
    },
    "sdk": {
        "url": "https://github.com/temporalio/sdk-go.git",
        "tag": "v1.44.0",
        "commit": "e3521a2ca1fcbb97655d7c6d44a7e629275f0443",
        "patch": "sdk-v1.44.0.patch",
    },
}


def run(*args, cwd=None, env=None):
    subprocess.run(args, cwd=cwd, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    destination = args.destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    if any(destination.iterdir()):
        parser.error("destination must be empty")
    patch_dir = Path(__file__).resolve().parent / "patches"
    provenance = {
        "build": {
            "toolchain": "go1.26.12", "goos": "linux", "goarch": "amd64", "cgo_enabled": 0,
            "version": "1.32.2+craftedsignal.4",
            "flags": ["-mod=readonly", "-trimpath", "-buildvcs=true", "-ldflags=-s -w"],
        }
    }
    for name, source in SOURCES.items():
        checkout = destination / name
        run("git", "clone", "--depth=1", "--branch", source["tag"], source["url"], str(checkout))
        actual = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True
        ).strip()
        if actual != source["commit"]:
            raise RuntimeError(f"{name} tag moved: expected {source['commit']}, got {actual}")
        patch = patch_dir / source["patch"]
        run("git", "apply", "--check", str(patch), cwd=checkout)
        run("git", "apply", str(patch), cwd=checkout)
        run("git", "diff", "--check", cwd=checkout)
        provenance[name] = {**source, "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest()}
    dependency_patch = patch_dir / "dependencies-security.patch"
    run("git", "apply", "--check", str(dependency_patch), cwd=destination / "server")
    run("git", "apply", str(dependency_patch), cwd=destination / "server")
    compression_patch = patch_dir / "compress-security.patch"
    run("git", "apply", "--check", str(compression_patch), cwd=destination / "server")
    run("git", "apply", str(compression_patch), cwd=destination / "server")
    otel_patch = patch_dir / "otel-security.patch"
    run("git", "apply", "--check", str(otel_patch), cwd=destination / "server")
    run("git", "apply", str(otel_patch), cwd=destination / "server")
    go_patch = patch_dir / "go-security.patch"
    run("git", "apply", "--check", str(go_patch), cwd=destination / "server")
    run("git", "apply", str(go_patch), cwd=destination / "server")
    exporter_patch = patch_dir / "exporter-security.patch"
    run("git", "apply", "--check", str(exporter_patch), cwd=destination / "server")
    run("git", "apply", str(exporter_patch), cwd=destination / "server")
    lifecycle_patch = patch_dir / "lifecycle-output.patch"
    run("git", "apply", "--check", str(lifecycle_patch), cwd=destination / "server")
    run("git", "apply", str(lifecycle_patch), cwd=destination / "server")
    provenance["server"]["lifecycle_patch_sha256"] = hashlib.sha256(lifecycle_patch.read_bytes()).hexdigest()
    version_patch = patch_dir / "version.patch"
    run("git", "apply", "--check", str(version_patch), cwd=destination / "server")
    run("git", "apply", str(version_patch), cwd=destination / "server")
    provenance["server"]["version_patch_sha256"] = hashlib.sha256(version_patch.read_bytes()).hexdigest()
    run("go", "mod", "edit", "-replace=go.temporal.io/sdk=../sdk", cwd=destination / "server",
        env={**os.environ, "GOTOOLCHAIN": "go1.26.12"})
    dependencies = json.loads((patch_dir.parent / "dependencies-security.lock.json").read_text())
    for module, expected in dependencies.items():
        actual = json.loads(subprocess.check_output(
            ["go", "mod", "download", "-json", module], cwd=destination / "server",
            env={**os.environ, "GOTOOLCHAIN": "go1.26.12"}, text=True,
        ))
        if {key: actual[key] for key in expected} != expected:
            raise RuntimeError(f"Security dependency lock mismatch: {module}")
    apk_lock = patch_dir.parent / "apk-packages.lock.json"
    provenance["security"] = {
        "dependency_patch_sha256": hashlib.sha256(dependency_patch.read_bytes()).hexdigest(),
        "compression_patch_sha256": hashlib.sha256(compression_patch.read_bytes()).hexdigest(),
        "otel_patch_sha256": hashlib.sha256(otel_patch.read_bytes()).hexdigest(),
        "go_patch_sha256": hashlib.sha256(go_patch.read_bytes()).hexdigest(),
        "exporter_patch_sha256": hashlib.sha256(exporter_patch.read_bytes()).hexdigest(),
        "otel_compatibility_upstream": {
            "commit": "7a50abf6dd4f1c95d289d2113ca61a0ee330b26a",
            "url": "https://github.com/temporalio/temporal/commit/7a50abf6dd4f1c95d289d2113ca61a0ee330b26a.patch",
            "patch_sha256": "f815fae83078a9d2a8ba2d97be356ca2b9d2d72f818f70e16aed971a5bcfbf0c",
        },
        "dependencies": dependencies,
        "apk_lock_sha256": hashlib.sha256(apk_lock.read_bytes()).hexdigest(),
        "alpine": json.loads(apk_lock.read_text()),
    }
    applier = patch_dir.parent / "apply-os-layer.sh"
    shutil.copyfile(applier, destination / applier.name)
    provenance["security"]["dockerfile_layer_applier_sha256"] = hashlib.sha256(applier.read_bytes()).hexdigest()
    for name in SOURCES:
        run("git", "diff", "--check", cwd=destination / name)
    (destination / "sources.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    print(f"Prepared patched sources at {destination}")


if __name__ == "__main__":
    main()
