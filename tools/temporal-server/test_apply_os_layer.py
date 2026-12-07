"""Exercise the Dockerfile's OCI-whiteout adapter against real filesystem state."""
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


class WhiteoutAdapterTests(unittest.TestCase):
    def test_removed_library_is_deleted_and_marker_is_not_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            filesystem = root / "filesystem"
            (filesystem / "usr/lib").mkdir(parents=True)
            (filesystem / "usr/lib/libz.so.1.3.2").write_bytes(b"old")
            with tarfile.open(root / "layer.tar", "w") as layer:
                layer.addfile(tarfile.TarInfo("usr/lib/.wh.libz.so.1.3.2"))
                library = tarfile.TarInfo("usr/lib/libz.so.1.4")
                library.size = 5
                layer.addfile(library, io.BytesIO(b"fixed"))
            subprocess.run(["sh", str(Path(__file__).with_name("apply-os-layer.sh")),
                            str(root / "layer.tar"), str(filesystem)], check=True)
            self.assertFalse((filesystem / "usr/lib/libz.so.1.3.2").exists())
            self.assertFalse((filesystem / "usr/lib/.wh.libz.so.1.3.2").exists())
            self.assertEqual((filesystem / "usr/lib/libz.so.1.4").read_bytes(), b"fixed")


if __name__ == "__main__":
    unittest.main()
