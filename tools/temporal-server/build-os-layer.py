#!/usr/bin/env python3
"""Install locked, signed Alpine security updates and export a deterministic layer."""

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import urllib.request

BASE = "docker.io/temporalio/server@sha256:3e11544607762c3187c12a63e289e03beddf46c21ebb52b47ccb77db179d6313"
# Release date, in days since the epoch. BusyBox adduser uses the wall clock even
# with SOURCE_DATE_EPOCH; the new locked klogd service account has no password.
LOCKED_ACCOUNT_DATE = "20792"


def digest_file(path):
    with path.open("rb") as stream:
        return digest_stream(stream)


def digest_stream(stream):
    digest = hashlib.sha256()
    while True:
        data = stream.read(1024 * 1024)
        if not data:
            return digest.hexdigest()
        digest.update(data)


def normalized_members(archive):
    members = {}
    for member in archive.getmembers():
        name = str(PurePosixPath(member.name))
        if name == ".":
            continue
        if name.startswith("/") or ".." in PurePosixPath(name).parts:
            raise RuntimeError(f"Unsafe exported path: {name}")
        member.name = name
        members[name] = member
    return members


def stable_pax(member):
    return {key: member.pax_headers[key] for key in sorted(member.pax_headers)
            if key not in {"mtime", "atime", "ctime"}}


def fingerprint(archive, member):
    attributes = (member.type, member.mode, member.uid, member.gid,
                  member.linkname, member.devmajor, member.devminor, stable_pax(member))
    return attributes, digest_stream(archive.extractfile(member)) if member.isfile() else None


def canonical_payload(name, payload):
    if name != "etc/shadow":
        return payload
    lines = []
    for line in payload.decode().splitlines(keepends=True):
        if line.startswith("klogd:"):
            fields = line.rstrip("\n").split(":")
            if len(fields) != 9 or fields[1] != "!":
                raise RuntimeError("Expected the new klogd service account to remain locked")
            fields[2] = LOCKED_ACCOUNT_DATE
            line = ":".join(fields) + "\n"
        lines.append(line)
    return "".join(lines).encode()


def layer_from_exports(before_path, after_path, output):
    """Use apk's real resulting files and database; normalize export timestamps only."""
    with tarfile.open(before_path) as before, tarfile.open(after_path) as after:
        old = normalized_members(before)
        new = normalized_members(after)
        changed = {name: member for name, member in new.items()
                   if name not in old or fingerprint(before, old[name]) != fingerprint(after, member)}
        removed = set(old) - set(new)
        # A parent whiteout already removes its entire subtree.
        removed = {name for name in removed if not any(str(parent) in removed
                   for parent in PurePosixPath(name).parents)}
        entries = {}
        for name in removed:
            path = PurePosixPath(name)
            whiteout = str(path.parent / (".wh." + path.name))
            entries[whiteout] = tarfile.TarInfo(whiteout)
        entries.update(changed)
        with tarfile.open(output, "w", format=tarfile.PAX_FORMAT) as layer:
            # Hard links must follow their regular file targets.
            for name in sorted(entries, key=lambda value: (entries[value].islnk(), value)):
                member = copy.copy(entries[name])
                member.mtime = 0
                member.uname = member.gname = ""
                member.pax_headers = stable_pax(member)
                data = after.extractfile(entries[name]) if name in changed and member.isfile() else None
                if data and name == "etc/shadow":
                    payload = canonical_payload(name, data.read())
                    member.size = len(payload)
                    data = io.BytesIO(payload)
                layer.addfile(member, data)
    return sorted(entries)


def installed_versions(installed):
    versions = {}
    for record in installed.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in record.splitlines() if ":" in line)
        if "P" in fields:
            versions[fields["P"]] = fields.get("V")
    return versions


def verify_installed(installed, lock, baseline=None):
    versions = installed_versions(installed)
    for package in lock["packages"]:
        if versions.get(package["name"]) != package["version"]:
            raise RuntimeError(f"Unexpected installed {package['name']}: {versions.get(package['name'])}")
    if baseline is not None:
        old = installed_versions(baseline)
        changed = {name for name in set(old) | set(versions) if old.get(name) != versions.get(name)}
        unexpected = changed - {package["name"] for package in lock["packages"]}
        if unexpected:
            raise RuntimeError(f"Unpinned package changes: {sorted(unexpected)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared_directory", type=Path)
    parser.add_argument("--machine", help="Start this existing Podman VM only if stopped; restore its prior state")
    args = parser.parse_args()
    root = args.prepared_directory.resolve()
    if not (root / "sources.json").is_file():
        parser.error("prepare sources first")
    layer = root / "os-security-layer.tar"
    if layer.exists():
        parser.error("OS layer already exists")
    lock_path = Path(__file__).with_name("apk-packages.lock.json")
    lock = json.loads(lock_path.read_text())
    packages_dir = root / "apk-packages"
    packages_dir.mkdir(exist_ok=True)
    for package in lock["packages"]:
        path = packages_dir / package["filename"]
        if not path.exists():
            with urllib.request.urlopen(package["url"]) as response:
                path.write_bytes(response.read())
        if path.stat().st_size != package["size"] or digest_file(path) != package["sha256"]:
            raise RuntimeError(f"Downloaded package failed integrity check: {package['filename']}")
    started_machine = False
    container = None
    try:
        if args.machine:
            info = json.loads(subprocess.check_output(["podman", "machine", "inspect", args.machine]))[0]
            if info["State"] == "stopped":
                subprocess.run(["podman", "machine", "start", args.machine], check=True)
                started_machine = True
            elif info["State"] != "running":
                raise RuntimeError(f"Unexpected Podman machine state: {info['State']}")
        container = subprocess.check_output([
            "podman", "create", "--platform", "linux/amd64", "--user", "0", "--network", "none",
            "--volume", f"{packages_dir}:/security-apks:ro", "--entrypoint", "/bin/sleep", BASE, "infinity",
        ], text=True).strip()
        subprocess.run(["podman", "start", container], check=True)
        subprocess.run(["podman", "export", "--output", str(root / "os-before.tar"), container], check=True)
        command = ["podman", "exec", container, "apk", "add", "--no-network", "--no-cache",
                   "--no-logfile", "--repositories-file", "/dev/null", "--upgrade"]
        command.extend("/security-apks/" + package["filename"] for package in lock["packages"])
        # apk verifies each signed package against the pinned official image's Alpine keys.
        subprocess.run(command, check=True)
        installed = subprocess.check_output(["podman", "exec", container, "cat", "/lib/apk/db/installed"], text=True)
        with tarfile.open(root / "os-before.tar") as before:
            baseline = before.extractfile("lib/apk/db/installed").read().decode()
        verify_installed(installed, lock, baseline)
        subprocess.run(["podman", "export", "--output", str(root / "os-after.tar"), container], check=True)
        paths = layer_from_exports(root / "os-before.tar", root / "os-after.tar", layer)
        evidence = {"base": BASE, "apk_lock_sha256": digest_file(lock_path),
                    "layer_sha256": digest_file(layer), "changed_paths": paths,
                    "normalization": {"entry_mtime": 0, "locked_klogd_account_date": LOCKED_ACCOUNT_DATE},
                    "installed_database_sha256": hashlib.sha256(installed.encode()).hexdigest(),
                    "packages": lock["packages"]}
        (root / "os-security.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
        print(json.dumps(evidence, indent=2))
    finally:
        if container:
            subprocess.run(["podman", "rm", "--force", container], check=True)
        if started_machine:
            subprocess.run(["podman", "machine", "stop", args.machine], check=True)


if __name__ == "__main__":
    main()
