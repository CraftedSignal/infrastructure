import hashlib
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RENDERER = ROOT / "scripts/temporal-image-post-renderer.py"
DIGEST = "sha256:" + "a" * 64


class TemporalImageRenderTest(unittest.TestCase):
    def render(self, manifest):
        return subprocess.run(
            ["python3", str(RENDERER)],
            input=manifest,
            text=True,
            capture_output=True,
        )

    def test_chart_images_use_canonical_digest_references(self):
        manifest = (
            f'    image: "temporalio/server:1.32.2@{DIGEST}"\n'
            f"    image: 'temporalio/admin-tools:1.32.2@{DIGEST}' # schema\n"
            f"    image: europe-west1-docker.pkg.dev/project/app@{DIGEST}\n"
        )
        result = self.render(manifest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            f'    image: "docker.io/temporalio/server@{DIGEST}"\n'
            f"    image: 'docker.io/temporalio/admin-tools@{DIGEST}' # schema\n"
            f"    image: europe-west1-docker.pkg.dev/project/app@{DIGEST}\n",
        )

    def test_digest_only_images_are_idempotent(self):
        manifest = f"  image: docker.io/temporalio/admin-tools@{DIGEST}\n"
        result = self.render(manifest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, manifest)

    def test_missing_or_malformed_temporal_digest_stops_rendering(self):
        for reference in [
            "temporalio/server:latest",
            "docker.io/temporalio/admin-tools:1.32.2",
            "temporalio/admin-tools:1.32.2@sha256:abc",
        ]:
            with self.subTest(reference=reference):
                result = self.render(
                    f"  image: temporalio/server:1.32.2@{DIGEST}\n"
                    f"  image: {reference}\n"
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("exact sha256", result.stderr)

    def test_other_fields_and_images_are_preserved(self):
        manifest = (
            "kind: ConfigMap\n"
            "data:\n"
            '  note: "temporalio/server:1.32.2"\n'
            "  image: temporalio/server-extra:latest\n"
            "  image: other.example/temporalio/server:latest\n"
        )
        result = self.render(manifest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, manifest)

    def test_renderer_checksum_is_verified_before_output(self):
        manifest = f"  image: temporalio/server:1.32.2@{DIGEST}\n"
        for checksum, accepted in [
            (hashlib.sha256(RENDERER.read_bytes()).hexdigest(), True),
            ("0" * 64, False),
        ]:
            with self.subTest(accepted=accepted):
                result = subprocess.run(
                    ["python3", str(RENDERER), "--expected-sha256", checksum],
                    input=manifest,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, accepted)
                if not accepted:
                    self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
