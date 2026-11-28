#!/usr/bin/env python3
"""Prepare an operator-only, read-only-source SQLite backup and private capture."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_database(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as database:
        database.execute("PRAGMA query_only=ON")
        database.execute("BEGIN")
        if database.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("database integrity check failed")
        if database.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("database foreign key check failed")
        schema = database.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name").fetchall()
        tables = database.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").fetchall()
        counts = {}
        for (name,) in tables:
            identifier = '"' + name.replace('"', '""') + '"'
            counts[name] = database.execute("SELECT count(*) FROM " + identifier).fetchone()[0]
        return {
            "integrity_check": "ok",
            "foreign_key_check": "ok",
            "user_version": database.execute("PRAGMA user_version").fetchone()[0],
            "schema_sha256": hashlib.sha256(json.dumps(schema, separators=(",", ":")).encode()).hexdigest(),
            "table_counts": counts,
        }


def write_private_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        path.chmod(0o600)
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def backup(source, destination):
    os.umask(0o077)
    started = datetime.now(timezone.utc).isoformat()
    # Exclusive creation also refuses an existing symlink. Never replace backups.
    with destination.open("xb"):
        pass
    destination.chmod(0o600)
    try:
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as original:
            original.execute("PRAGMA query_only=ON")
            mode = original.execute("PRAGMA journal_mode").fetchone()[0]
            if mode == "wal" and not all(Path(str(source) + suffix).is_file() for suffix in ("-wal", "-shm")):
                raise RuntimeError("read-only WAL backup requires existing WAL and SHM sidecars")
            original.execute("BEGIN")
            original.execute("SELECT count(*) FROM sqlite_schema").fetchone()
            deadline = time.monotonic() + 180

            def progress(_status, _remaining, _total):
                if time.monotonic() > deadline:
                    raise TimeoutError("online backup exceeded its read window")

            with closing(sqlite3.connect(destination)) as saved:
                original.backup(saved, pages=256, progress=progress, sleep=0.05)
                # Only the destination is changed: retain a standalone backup.
                saved.execute("PRAGMA journal_mode=DELETE")
        metadata = {
            "schema_version": 1,
            "started_at": started,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "sqlite_version": sqlite3.sqlite_version,
            "size_bytes": destination.stat().st_size,
            "sha256": sha256(destination),
            "database": inspect_database(destination),
        }
        write_private_json(Path(str(destination) + ".json"), metadata)
        return metadata
    except BaseException:
        destination.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(destination) + suffix).unlink(missing_ok=True)
        raise


def render_job(image, writer_hash, name):
    prefix = r"europe-west1-docker\.pkg\.dev/craftedsignal-shared/craftedsignal/"
    if not re.fullmatch(prefix + r"[a-z0-9][a-z0-9-]*@sha256:[a-f0-9]{64}", image):
        raise ValueError("utility must use a reviewed immutable shared Artifact Registry digest")
    if not re.fullmatch(r"[a-z0-9]{6,16}", writer_hash) or not re.fullmatch(r"ti-bot-backup-[a-z0-9-]{1,35}", name):
        raise ValueError("invalid writer revision or temporary job name")
    source = Path(__file__).read_text()
    labels = {"app.kubernetes.io/name": "ti-bot-backup", "app.kubernetes.io/component": "operator-recovery"}
    container = {
        "name": "backup", "image": image, "imagePullPolicy": "IfNotPresent",
        "command": ["/usr/local/bin/python3", "-I", "-B", "-c", source],
        "args": ["backup", "--source", "/source/data.db", "--destination", "/work/backup.db", "--hold-seconds", "900"],
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
        "resources": {"requests": {"cpu": "50m", "memory": "256Mi", "ephemeral-storage": "2Gi"}, "limits": {"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "2Gi"}},
        "volumeMounts": [{"name": "source", "mountPath": "/source", "readOnly": True}, {"name": "work", "mountPath": "/work"}],
        "readinessProbe": {"exec": {"command": ["/usr/local/bin/python3", "-I", "-B", "-c", "from pathlib import Path; raise SystemExit(not Path('/work/ready').is_file())"]}, "periodSeconds": 3},
    }
    pod_spec = {
        "restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False,
        "serviceAccountName": "default",
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
        # Omit fsGroup entirely: mounting the source must never request chown.
        "nodeSelector": {"cloud.google.com/compute-class": "craftedsignal-confidential-sev-ondemand"},
        "affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [{"labelSelector": {"matchLabels": {"app.kubernetes.io/name": "ti-bot", "pod-template-hash": writer_hash}}, "namespaces": ["ti-bot"], "topologyKey": "kubernetes.io/hostname"}]}},
        "containers": [container],
        "volumes": [{"name": "source", "persistentVolumeClaim": {"claimName": "ti-bot-data", "readOnly": True}}, {"name": "work", "emptyDir": {"sizeLimit": "1500Mi"}}],
    }
    return {
        "apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name, "namespace": "ti-bot", "labels": labels, "annotations": {"craftedsignal.io/recovery-script-sha256": hashlib.sha256(source.encode()).hexdigest()}},
        "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 1200, "ttlSecondsAfterFinished": 600, "template": {"metadata": {"labels": labels}, "spec": pod_spec}},
    }


def capture(pod, directory):
    if not re.fullmatch(r"ti-bot-backup-[a-z0-9-]+", pod):
        raise ValueError("capture is restricted to temporary backup pods")
    encryption = subprocess.run(["fdesetup", "status"], capture_output=True, text=True, check=True)
    if "FileVault is On." not in encryption.stdout:
        raise RuntimeError("local encrypted storage has not been verified")
    repository = Path(__file__).resolve().parents[2]
    if directory.resolve().is_relative_to(repository):
        raise ValueError("private backups must be outside the repository")
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    command = ["kubectl", "exec", "-n", "ti-bot", pod, "-c", "backup", "--", "/usr/local/bin/python3", "-I", "-B", "-c"]
    # Capture every binary byte in a private file, never in terminal/tool output.
    remote_manifest = subprocess.run(command + ["from pathlib import Path; import sys; sys.stdout.buffer.write(Path('/work/backup.db.json').read_bytes())"], capture_output=True, check=True)
    metadata = json.loads(remote_manifest.stdout)
    destination = directory / "backup.db"
    try:
        with destination.open("xb") as stream:
            destination.chmod(0o600)
            result = subprocess.run(command + ["import shutil,sys; shutil.copyfileobj(open('/work/backup.db','rb'),sys.stdout.buffer,1024*1024)"], stdout=stream, stderr=subprocess.PIPE)
            if result.returncode:
                raise RuntimeError("private backup stream failed")
            stream.flush()
            os.fsync(stream.fileno())
        if destination.stat().st_size != metadata["size_bytes"] or sha256(destination) != metadata["sha256"]:
            raise RuntimeError("captured backup identity mismatch")
        if inspect_database(destination) != metadata["database"]:
            raise RuntimeError("captured backup contents failed verification")
        write_private_json(directory / "backup.db.json", metadata)
        write_private_json(directory / "capture.json", {"pod": pod, "namespace": "ti-bot", "captured_at": datetime.now(timezone.utc).isoformat(), "sha256": metadata["sha256"]})
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_subparsers(dest="operation", required=True)
    save = operations.add_parser("backup")
    save.add_argument("--source", type=Path, required=True)
    save.add_argument("--destination", type=Path, required=True)
    save.add_argument("--hold-seconds", type=int, default=0)
    render = operations.add_parser("render")
    render.add_argument("--image", required=True)
    render.add_argument("--writer-hash", required=True)
    render.add_argument("--name", required=True)
    transfer = operations.add_parser("capture")
    transfer.add_argument("--pod", required=True)
    transfer.add_argument("--directory", type=Path, required=True)
    inspect = operations.add_parser("inspect")
    inspect.add_argument("--database", type=Path, required=True)
    inspect.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.operation == "render":
            print(json.dumps(render_job(args.image, args.writer_hash, args.name), indent=2))
        elif args.operation == "backup":
            if not 0 <= args.hold_seconds <= 900:
                raise ValueError("backup hold exceeds the operator capture window")
            backup(args.source, args.destination)
            if args.hold_seconds:
                with (args.destination.parent / "ready").open("xb"):
                    pass
            print("backup-ready", flush=True)
            time.sleep(args.hold_seconds)
        elif args.operation == "capture":
            capture(args.pod, args.directory)
            print("private-backup-captured")
        else:
            write_private_json(args.output, inspect_database(args.database))
            print("inspection-ready")
    except (OSError, sqlite3.Error, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Database contents and captured stdout never enter operator logs.
        print("recovery operation failed (" + type(error).__name__ + ")", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
