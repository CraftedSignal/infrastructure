import base64
import gzip
import json
from pathlib import Path
import tempfile
import unittest

import transfer_reports as transfer


class TransferReportsTest(unittest.TestCase):
    def test_sanitized_reports_round_trip_without_artifact_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            source.mkdir()
            reports = {"summary.json": {"complete": False}, "inventory.json": {"images": []}, "scan-0.json": {"high_critical": 1}}
            for name, value in reports.items():
                (source / name).write_text(json.dumps(value))
            bundle = transfer.pack(source)
            target = Path(directory) / "target"
            transfer.unpack(bundle, target)
            self.assertEqual(reports, {p.name: json.loads(p.read_text()) for p in target.iterdir()})
            self.assertTrue(all(p.stat().st_mode & 0o077 == 0 for p in target.iterdir()))

    def test_path_traversal_and_unknown_files_are_rejected_before_writes(self):
        for name in ("../secret.json", "/tmp/secret.json", "credentials.json", "scan-0/1.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                bundle = base64.b64encode(gzip.compress(json.dumps({"schema": 1, "files": {"summary.json": {}, "inventory.json": {}, name: {}}}).encode())).decode()
                target = Path(directory) / "target"
                with self.assertRaises(ValueError):
                    transfer.unpack(bundle, target)
                self.assertFalse(target.exists())

    def test_expansion_bombs_and_trailing_gzip_data_are_rejected(self):
        for raw in (gzip.compress(b"a" * (transfer.MAX_RAW + 1)), gzip.compress(b"{}") + gzip.compress(b"{}")):
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                transfer.unpack(base64.b64encode(raw).decode(), Path(directory) / "target")

    def test_missing_partial_oversized_and_non_base64_packets_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            for bundle in ("", "*", "a" * (transfer.MAX_ENCODED + 1), base64.b64encode(gzip.compress(b'{"schema":1,"files":{}}')).decode()):
                with self.subTest(size=len(bundle)), self.assertRaises(ValueError):
                    transfer.unpack(bundle, target)

    def test_existing_target_and_source_symlinks_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / "summary.json").write_text("{}")
            (source / "inventory.json").symlink_to(source / "summary.json")
            with self.assertRaises(ValueError):
                transfer.pack(source)
