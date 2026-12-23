#!/usr/bin/env python3
"""Verify the archived image's actual amd64 executable and release provenance."""

import argparse
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expected-version", default="1.32.2+craftedsignal.3")
    parser.add_argument("--machine", help="Start this existing Podman VM if stopped, then restore its state")
    args = parser.parse_args()
    archive = args.archive.resolve()
    evidence = json.loads(archive.with_suffix(".json").read_text())
    expected_version = "temporal version " + args.expected_version
    crane = ["go", "run", "github.com/google/go-containerregistry/cmd/crane@v0.20.7"]
    digest = subprocess.check_output(crane + ["digest", "--tarball", str(archive)], text=True).strip()
    if digest != evidence["image_digest"]:
        raise RuntimeError("Archive manifest digest differs from release evidence")
    started_machine = False
    try:
        if args.machine:
            info = json.loads(subprocess.check_output(["podman", "machine", "inspect", args.machine]))[0]
            if info["State"] == "stopped":
                subprocess.run(["podman", "machine", "start", args.machine], check=True)
                started_machine = True
            elif info["State"] != "running":
                raise RuntimeError(f"Unexpected Podman machine state: {info['State']}")
        subprocess.run(["podman", "load", "--input", str(archive)], check=True)
        target = evidence["target"]
        config = json.loads(subprocess.check_output(["podman", "image", "inspect", target]))[0]
        if (config["Architecture"], config["Os"], config["Config"]["User"],
                config["Config"]["WorkingDir"], config["Config"]["Cmd"]) != (
                "amd64", "linux", "temporal", "/etc/temporal", ["/etc/temporal/entrypoint.sh"]):
            raise RuntimeError("Unexpected runtime architecture or inherited configuration")
        def execute(entrypoint, *arguments):
            return subprocess.check_output([
                "podman", "run", "--rm", "--platform", "linux/amd64", "--network", "none",
                "--entrypoint", entrypoint, target, *arguments,
            ], text=True).strip()
        version = execute("/usr/local/bin/temporal-server", "--version")
        if version != expected_version:
            raise RuntimeError(f"Executable version mismatch: expected {expected_version!r}, got {version!r}")
        for path, key in [
            ("/usr/local/bin/temporal-server", "binary_sha256"),
            ("/etc/temporal/patched-sources.json", "sources_sha256"),
            ("/etc/temporal/os-security.json", "os_provenance_sha256"),
        ]:
            if execute("/usr/bin/sha256sum", path).split()[0] != evidence[key]:
                raise RuntimeError(f"Packaged content differs from provenance: {path}")
        result = {"image_digest": digest, "version": version,
                  "architecture": "amd64", "user": "temporal", "packaged_hashes_verified": True}
        archive.with_suffix(".runtime.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(json.dumps(result, indent=2))
    finally:
        if started_machine:
            subprocess.run(["podman", "machine", "stop", args.machine], check=True)


if __name__ == "__main__":
    main()
