import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("online_backup.py")


class OnlineBackupTest(unittest.TestCase):
    def run_script(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True)

    def test_online_backup_includes_committed_wal_without_changing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "source.db", root / "backup.db"
            with sqlite3.connect(source) as writer:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("PRAGMA user_version=11")
                writer.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, state TEXT)")
                writer.executemany("INSERT INTO records(state) VALUES (?)", [("pending",), ("approved",), ("published",)])
                writer.commit()
                source_files = [source, Path(str(source) + "-wal")]
                before = [hashlib.sha256(p.read_bytes()).hexdigest() for p in source_files]
                result = self.run_script("backup", "--source", source, "--destination", destination)
                self.assertEqual(result.returncode, 0, result.stderr)
                metadata = json.loads(Path(str(destination) + ".json").read_text())
                self.assertEqual(metadata["database"]["table_counts"], {"records": 3})
                self.assertEqual(metadata["database"]["user_version"], 11)
                self.assertEqual(metadata["sha256"], hashlib.sha256(destination.read_bytes()).hexdigest())
                self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
                self.assertEqual(before, [hashlib.sha256(p.read_bytes()).hexdigest() for p in source_files])
                self.assertFalse(Path(str(destination) + "-wal").exists())
                self.assertNotIn("pending", result.stdout)

    def test_existing_backup_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "source.db", root / "backup.db"
            with sqlite3.connect(source) as connection:
                connection.execute("CREATE TABLE records (id INTEGER)")
            destination.write_bytes(b"retained private backup")
            result = self.run_script("backup", "--source", source, "--destination", destination)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(destination.read_bytes(), b"retained private backup")

    def test_render_job_preserves_storage_and_network_boundaries(self):
        image = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/sqlite-backup@sha256:" + "a" * 64
        result = self.run_script("render", "--image", image, "--writer-hash", "55b946d45b", "--name", "ti-bot-backup-test")
        self.assertEqual(result.returncode, 0, result.stderr)
        job = json.loads(result.stdout)
        spec = job["spec"]["template"]["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertNotIn("fsGroup", spec["securityContext"])
        self.assertEqual(spec["securityContext"]["runAsUser"], 1000)
        container = spec["containers"][0]
        self.assertEqual(container["image"], image)
        self.assertNotIn("env", container)
        self.assertNotIn("envFrom", container)
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(spec["volumes"][0]["persistentVolumeClaim"], {"claimName": "ti-bot-data", "readOnly": True})
        self.assertTrue(container["volumeMounts"][0]["readOnly"])
        self.assertNotEqual(job["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/name"], "ti-bot")
        affinity = spec["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]
        self.assertEqual(affinity["topologyKey"], "kubernetes.io/hostname")
        self.assertEqual(affinity["labelSelector"]["matchLabels"], {"app.kubernetes.io/name": "ti-bot", "pod-template-hash": "55b946d45b"})

    def test_floating_utility_image_is_rejected(self):
        result = self.run_script("render", "--image", "python:alpine", "--writer-hash", "55b946d45b", "--name", "ti-bot-backup-test")
        self.assertNotEqual(result.returncode, 0)

    def test_capture_keeps_bytes_private_and_rejects_corrupt_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, backup = root / "source.db", root / "backup.db"
            with sqlite3.connect(source) as connection:
                connection.execute("CREATE TABLE records (value TEXT)")
                connection.execute("INSERT INTO records VALUES ('PRIVATE_ROW_SENTINEL')")
            result = self.run_script("backup", "--source", source, "--destination", backup)
            self.assertEqual(result.returncode, 0, result.stderr)
            commands = root / "commands"
            commands.mkdir()
            (commands / "fdesetup").write_text("#!/bin/sh\nprintf 'FileVault is On.\\n'\n")
            (commands / "kubectl").write_text(
                "#!" + sys.executable + "\nimport os,sys\nfrom pathlib import Path\n"
                "root=Path(os.environ['BACKUP_FIXTURE'])\n"
                "name='backup.db.json' if 'backup.db.json' in sys.argv[-1] else 'backup.db'\n"
                "data=(root/name).read_bytes()\n"
                "if name=='backup.db' and os.environ.get('CORRUPT_STREAM'): data=b'broken'\n"
                "sys.stdout.buffer.write(data)\n"
            )
            for command in commands.iterdir():
                command.chmod(0o700)
            for corrupt in (False, True):
                with self.subTest(corrupt=corrupt):
                    target = root / ("corrupt" if corrupt else "captured")
                    environment = dict(os.environ, PATH=str(commands), BACKUP_FIXTURE=str(root))
                    if corrupt:
                        environment["CORRUPT_STREAM"] = "yes"
                    result = subprocess.run([sys.executable, str(SCRIPT), "capture", "--pod", "ti-bot-backup-test-abc", "--directory", str(target)], capture_output=True, text=True, env=environment)
                    self.assertNotIn("PRIVATE_ROW_SENTINEL", result.stdout + result.stderr)
                    if corrupt:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse((target / "backup.db").exists())
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual((target / "backup.db").read_bytes(), backup.read_bytes())
                        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
                        self.assertEqual((target / "backup.db").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
