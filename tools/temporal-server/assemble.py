#!/usr/bin/env python3
"""Assemble a local patched Temporal image archive without publishing it."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile


BASE = "docker.io/temporalio/server@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670"
TARGET = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/temporal-server:1.32.2-craftedsignal.4"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared_directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.prepared_directory.resolve()
    output = args.output.resolve()
    if output.exists():
        parser.error("output already exists")
    os_evidence = json.loads((source / "os-security.json").read_text())
    provenance = json.loads((source / "sources.json").read_text())
    if os_evidence["apk_lock_sha256"] != provenance["security"]["apk_lock_sha256"]:
        parser.error("OS security layer and sources use different package locks")
    os_layer = source / "os-security-layer.tar"
    if hashlib.sha256(os_layer.read_bytes()).hexdigest() != os_evidence["layer_sha256"]:
        parser.error("OS security layer digest does not match its provenance")
    layer = source / "patched-runtime-layer.tar"
    with tarfile.open(layer, "w", format=tarfile.USTAR_FORMAT) as archive:
        for filename, target, mode in [
            ("temporal-server", "usr/local/bin/temporal-server", 0o755),
            ("sources.json", "etc/temporal/patched-sources.json", 0o644),
            ("os-security.json", "etc/temporal/os-security.json", 0o644),
        ]:
            path = source / filename
            data = path.read_bytes()
            info = tarfile.TarInfo(target)
            info.size = len(data)
            info.mtime = 0
            info.uid = info.gid = 1000
            info.uname = info.gname = "temporal"
            info.mode = mode
            archive.addfile(info, io.BytesIO(data))
    crane = ["go", "run", "github.com/google/go-containerregistry/cmd/crane@v0.20.7"]
    platform_digest = subprocess.check_output(
        crane + ["digest", "--platform=linux/amd64", BASE], text=True
    ).strip()
    platform_base = BASE.split("@", 1)[0] + "@" + platform_digest
    if platform_base != os_evidence["base"]:
        parser.error("OS security layer was prepared against a different base")
    subprocess.run(
        crane + ["mutate", platform_base, "--platform=linux/amd64", "--append", str(os_layer), "--append", str(layer),
                 "--tag", TARGET, "--output", str(output),
                 "--label", "com.craftedsignal.temporal.patchset=20261212.4",
                 "--label", "com.temporal.server.version=1.32.2+craftedsignal.4",
                 "--label", "org.opencontainers.image.version=1.32.2+craftedsignal.4",
                 "--annotation", "org.opencontainers.image.base.name=docker.io/temporalio/server",
                 "--annotation", "org.opencontainers.image.base.digest=" + BASE.split("@", 1)[1]],
        check=True,
    )
    digest = subprocess.check_output(crane + ["digest", "--tarball", str(output)], text=True).strip()
    evidence = {
        "base": BASE, "platform_base": platform_base, "target": TARGET, "image_digest": digest,
        "binary_sha256": hashlib.sha256((source / "temporal-server").read_bytes()).hexdigest(),
        "sources_sha256": hashlib.sha256((source / "sources.json").read_bytes()).hexdigest(),
        "os_layer_sha256": os_evidence["layer_sha256"],
        "os_provenance_sha256": hashlib.sha256((source / "os-security.json").read_bytes()).hexdigest(),
        "archive_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    }
    output.with_suffix(".json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
