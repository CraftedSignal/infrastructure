"""Verify security layers retain package records and filesystem semantics."""

import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("os_layer", Path(__file__).with_name("build-os-layer.py"))
os_layer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(os_layer)


def write_export(path, files, mtime):
    with tarfile.open(path, "w") as archive:
        for name, value in files.items():
            info = tarfile.TarInfo(name)
            info.mtime = mtime
            info.mode = 0o755 if name.endswith("/") else 0o644
            if name.endswith("/"):
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(value, tuple):
                info.type = tarfile.SYMTYPE
                info.linkname = value[0]
                archive.addfile(info)
            else:
                info.size = len(value)
                archive.addfile(info, io.BytesIO(value))


class SecurityLayerTests(unittest.TestCase):
    def test_only_changed_files_and_deletions_are_in_layer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = {"lib/": b"", "lib/crypto": b"old", "lib/obsolete": b"old", "etc/config": b"same"}
            after = {"lib/": b"", "lib/crypto": b"fixed", "lib/apk/db/installed": b"P:libcrypto3\nV:3.5.10-r0\n", "etc/config": b"same", "bin/sh": ("/bin/busybox",)}
            write_export(root / "before.tar", before, 100)
            write_export(root / "after.tar", after, 200)
            os_layer.layer_from_exports(root / "before.tar", root / "after.tar", root / "layer.tar")
            with tarfile.open(root / "layer.tar") as layer:
                self.assertEqual(layer.getnames(), ["bin/sh", "lib/.wh.obsolete", "lib/apk/db/installed", "lib/crypto"])
                self.assertEqual(layer.extractfile("lib/apk/db/installed").read(), after["lib/apk/db/installed"])
                self.assertEqual(layer.getmember("bin/sh").linkname, "/bin/busybox")
                self.assertEqual(layer.getmember("lib/.wh.obsolete").size, 0)

    def test_layer_is_independent_of_export_timestamps_and_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_export(root / "before.tar", {"keep": b"same", "update": b"old"}, 100)
            for run in (1, 2):
                items = [("keep", b"same"), ("update", b"fixed"), ("new", b"new")]
                if run == 2:
                    items.reverse()
                write_export(root / "after.tar", dict(items), 200 * run)
                os_layer.layer_from_exports(root / "before.tar", root / "after.tar", root / f"layer{run}.tar")
            self.assertEqual((root / "layer1.tar").read_bytes(), (root / "layer2.tar").read_bytes())

    def test_installed_package_versions_must_match_lock(self):
        lock = {"packages": [{"name": "libcrypto3", "version": "3.5.10-r0"}]}
        os_layer.verify_installed("P:libcrypto3\nV:3.5.10-r0\n\nP:other\nV:1\n", lock)
        with self.assertRaisesRegex(RuntimeError, "libcrypto3"):
            os_layer.verify_installed("P:libcrypto3\nV:3.5.9-r0\n", lock)
        with self.assertRaisesRegex(RuntimeError, "Unpinned package changes"):
            os_layer.verify_installed("P:libcrypto3\nV:3.5.10-r0\n\nP:other\nV:2\n", lock,
                                      "P:libcrypto3\nV:3.5.9-r0\n\nP:other\nV:1\n")

    def test_locked_system_account_creation_date_is_reproducible(self):
        first = b"root:*:0:0:99999:7:::\nklogd:!:20792:0:99999:7:::\n"
        second = first.replace(b"klogd:!:20792", b"klogd:!:20999")
        self.assertEqual(os_layer.canonical_payload("etc/shadow", first),
                         os_layer.canonical_payload("etc/shadow", second))
        self.assertEqual(os_layer.canonical_payload("etc/shadow", first), first)
        with self.assertRaisesRegex(RuntimeError, "locked"):
            os_layer.canonical_payload("etc/shadow", first.replace(b"klogd:!:", b"klogd:password:"))


if __name__ == "__main__":
    unittest.main()
