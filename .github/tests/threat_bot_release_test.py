"""Exercise artifact validation and paired deployment updates without cloud access."""
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from threat_bot_test_fixture import historical_pair

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/threat-bot-release.py"


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.source = self.root / "source"
        self.source.mkdir()
        for name, data in {".gitignore": "ignored.go\n", "go.mod": "module example.org/test\n\ngo 1.27.4\n", "go.sum": "locked\n", "Dockerfile": "FROM golang:1.27.4@sha256:" + "a" * 64 + " AS build\nFROM scratch\n"}.items():
            (self.source / name).write_text(data)
        subprocess.run(["git", "init", "-q", str(self.source)], check=True)
        subprocess.run(["git", "-C", str(self.source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.source), "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"], check=True)
        self.sha = subprocess.check_output(["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True).strip()
        self.context = self.root / "export"
        self.export()
        self.image_id = "sha256:" + "b" * 64
        self.infra_sha = "c" * 40
        historical = historical_pair(self.root / "historical", ROOT)
        self.config = historical.config
        self.manifest = self.root / "deployment.yaml"
        # Explicit bootstrap fixture: tests must still work after the committed
        # deployment transitions to a canonical image with complete provenance.
        self.legacy_source = "8c978278ab506cb3d9c2262401897488f9bc9f40"
        legacy_image = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/ti-bot"
        legacy_digest = "sha256:9026a3131d94a7339ead29527f09783ef570433ab68c3ba981b32469995ce57b"
        manifest = historical.manifest.read_text()
        for key, value in (("source-repository", "CraftedSignal/ti-bot"), ("source-revision", self.legacy_source)):
            manifest = re.sub(r"^(    threat-bot\.craftedsignal\.io/" + key + r": ).+$",
                              lambda match: match[1] + '"' + value + '"', manifest, flags=re.M)
        manifest = re.sub(r"^          image: .+$", "          image: " + legacy_image + "@" + legacy_digest, manifest, flags=re.M)
        manifest = re.sub(r"^          # Source: .+$", "          # Source: CraftedSignal/ti-bot@" + self.legacy_source + ". Digest-pinned release.", manifest, flags=re.M)
        self.manifest.write_text(manifest)
        self.record = self.root / "release-prod.json"
        self.record.write_text(json.dumps({
            "schema_version": 1, "status": "legacy-current-manifest",
            "source": {"repository": "CraftedSignal/ti-bot", "sha": self.legacy_source,
                       "export_tree_sha256": None, "go_mod_sha256": None, "go_sum_sha256": None},
            "image": {"repository": legacy_image, "digest": legacy_digest},
            "builder": None, "config_sha256": None, "docker": None, "toolchain": None,
        }))
        (self.bundle / "image.tar").write_bytes(b"synthetic archive bytes; never executed")

    def invoke(self, *args, success=True):
        # These tests assert CLI stdout. A runner's output file belongs to the
        # workflow, not to the child CLI invoked by a test fixture.
        env = os.environ.copy()
        env.pop("GITHUB_OUTPUT", None)
        result = subprocess.run(["python3", str(SCRIPT), *map(str, args)], text=True, capture_output=True, env=env)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def export(self):
        self.invoke("export", "--source", self.source, "--source-sha", self.sha, "--context", self.context)

    def capture(self):
        self.invoke("capture", "--source", self.source, "--context", self.context, "--config", self.config, "--bundle", self.bundle,
                    "--source-sha", self.sha, "--infrastructure-sha", self.infra_sha,
                    "--image-id", self.image_id, "--toolchain", "go1.27.4", "--run-id", "123")
        return hashlib.sha256((self.bundle / "checksums.sha256").read_bytes()).hexdigest()

    def verify(self, checksum, **kwargs):
        return self.invoke("verify", "--bundle", self.bundle, "--checksums-sha256", checksum,
                           "--source-sha", self.sha, "--infrastructure-sha", self.infra_sha,
                           "--image-id", self.image_id, **kwargs)

    def test_valid_bundle_records_exact_inputs_and_verifies(self):
        self.verify(self.capture())
        data = json.loads((self.bundle / "candidate.json").read_text())
        self.assertEqual(data["source"]["sha"], self.sha)
        self.assertEqual(data["source"]["go_mod_sha256"], hashlib.sha256((self.source / "go.mod").read_bytes()).hexdigest())
        self.assertEqual(data["docker"]["base_images"], ["golang:1.27.4@sha256:" + "a" * 64, "scratch"])

    def test_archive_or_metadata_tampering_is_rejected(self):
        checksum = self.capture()
        for name in ("image.tar", "candidate.json"):
            old = (self.bundle / name).read_bytes()
            (self.bundle / name).write_bytes(old + b"tamper")
            self.verify(checksum, success=False)
            (self.bundle / name).write_bytes(old)
        self.verify("0" * 64, success=False)

    def test_capture_rejects_untracked_and_ignored_source_files(self):
        for name in ("untracked.go", "ignored.go"):
            with self.subTest(name=name):
                extra = self.context / name
                extra.parent.mkdir(exist_ok=True)
                extra.write_text("package sentinel\n// Harmless generated-file regression.\n")
                try:
                    self.invoke("capture", "--source", self.source, "--context", self.context, "--config", self.config, "--bundle", self.bundle,
                                "--source-sha", self.sha, "--infrastructure-sha", self.infra_sha,
                                "--image-id", self.image_id, "--toolchain", "go1.27.4", "--run-id", "123", success=False)
                finally:
                    extra.unlink()

    def test_candidate_requires_pinned_base_and_clean_locked_inputs(self):
        (self.context / "Dockerfile").write_text("FROM golang:latest\n")
        self.invoke("capture", "--source", self.source, "--context", self.context, "--config", self.config, "--bundle", self.bundle,
                    "--source-sha", self.sha, "--infrastructure-sha", self.infra_sha,
                    "--image-id", self.image_id, "--toolchain", "go1.27.4", "--run-id", "123", success=False)
        (self.source / "Dockerfile").write_text("FROM golang:latest\n")
        subprocess.run(["git", "-C", str(self.source), "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qam", "unpinned base"], check=True)
        self.sha = subprocess.check_output(["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True).strip()
        shutil.rmtree(self.context)
        self.export()
        result = self.invoke("capture", "--source", self.source, "--context", self.context, "--config", self.config, "--bundle", self.bundle,
                             "--source-sha", self.sha, "--infrastructure-sha", self.infra_sha,
                             "--image-id", self.image_id, "--toolchain", "go1.27.4", "--run-id", "123", success=False)
        self.assertIn("base must be digest-pinned", result.stderr)

    def test_export_uses_the_commit_not_dirty_checkout_files(self):
        (self.source / "go.mod").write_text("modified checkout contents\n")
        for name in ("untracked.go", "ignored.go"):
            (self.source / name).write_text("package sentinel\n")
        shutil.rmtree(self.context)
        self.export()
        self.assertIn("module example.org/test", (self.context / "go.mod").read_text())
        for name in ("untracked.go", "ignored.go"):
            self.assertFalse((self.context / name).exists())
        self.verify(self.capture())

    def test_context_gate_rejects_tracked_changes_and_mode_drift(self):
        path = self.context / "go.mod"
        original = path.read_bytes()
        path.write_bytes(original + b"// harmless generated comment\n")
        self.invoke("check-context", "--source", self.source, "--source-sha", self.sha,
                    "--context", self.context, success=False)
        path.write_bytes(original)
        path.chmod(0o755)
        self.invoke("check-context", "--source", self.source, "--source-sha", self.sha,
                    "--context", self.context, success=False)

    def test_even_resealed_metadata_must_match_validation_job_identity(self):
        self.capture()
        path = self.bundle / "candidate.json"
        data = json.loads(path.read_text())
        data["source"]["sha"] = "e" * 40
        path.write_text(json.dumps(data))
        checksums = "".join(hashlib.sha256((self.bundle / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in ("candidate.json", "image.tar"))
        (self.bundle / "checksums.sha256").write_text(checksums)
        result = self.verify(hashlib.sha256(checksums.encode()).hexdigest(), success=False)
        self.assertIn("source mismatch", result.stderr)

    def propose(self, success=True):
        return self.invoke("propose", "--candidate", self.bundle / "candidate.json", "--config", self.config,
                           "--manifest", self.manifest, "--record", self.record, "--digest", "sha256:" + "d" * 64,
                           "--output-directory", self.root / "proposal", success=success)

    def validate_pin(self, manifest=None, record=None, success=True):
        return self.invoke("validate-pin", "--manifest", manifest or self.manifest,
                           "--record", record or self.record, "--config", self.config, success=success)

    def test_proposal_is_nonmutating_and_paired_patch_reproduces_artifacts(self):
        self.capture()
        old_manifest, old_record = self.manifest.read_bytes(), self.record.read_bytes()
        self.propose()
        self.assertEqual(old_manifest, self.manifest.read_bytes())
        self.assertEqual(old_record, self.record.read_bytes())
        proposed = self.root / "proposal"
        result = self.validate_pin(proposed / "deployment.yaml", proposed / "release-prod.json")
        self.assertIn("threat-bot@sha256:" + "d" * 64, result.stdout)
        self.assertIn("claimName: ti-bot-data", (proposed / "deployment.yaml").read_text())
        # Apply the proposal as a maintainer would; it must update both paths together.
        checkout = self.root / "review"
        folder = checkout / "k8s/threat-bot"
        folder.mkdir(parents=True)
        (folder / "deployment.yaml").write_bytes(old_manifest)
        (folder / "release-prod.json").write_bytes(old_record)
        subprocess.run(["git", "apply", str(proposed / "threat-bot-release.patch")], cwd=checkout, check=True)
        for name in ("deployment.yaml", "release-prod.json"):
            self.assertEqual((folder / name).read_bytes(), (proposed / name).read_bytes())

    def test_bootstrap_uses_exact_committed_pin_and_records_unknowns(self):
        result = self.validate_pin()
        data = json.loads(self.record.read_text())
        self.assertIn(data["image"]["repository"] + "@" + data["image"]["digest"], result.stdout)
        self.assertIsNone(data["builder"])

    def test_runner_output_file_does_not_change_cli_test_output(self):
        output = self.root / "runner-output"
        output.write_text("existing\n")
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
            result = self.validate_pin()
        data = json.loads(self.record.read_text())
        self.assertIn(data["image"]["repository"] + "@" + data["image"]["digest"], result.stdout)
        self.assertEqual("existing\n", output.read_text())

    def test_deploy_mode_rejects_bootstrap_without_emitting_a_pin(self):
        result = self.invoke("validate-pin", "--require-canonical", "--manifest", self.manifest,
                             "--record", self.record, "--config", self.config, success=False)
        self.assertIn("deployment requires a reviewed canonical release", result.stderr)
        self.assertNotIn("digest_image=", result.stdout)

    def test_deploy_mode_accepts_a_reviewed_canonical_pair(self):
        self.capture()
        self.propose()
        folder = self.root / "proposal"
        result = self.invoke("validate-pin", "--require-canonical", "--manifest", folder / "deployment.yaml",
                             "--record", folder / "release-prod.json", "--config", self.config)
        self.assertIn("threat-bot@sha256:" + "d" * 64, result.stdout)

    def test_mutable_duplicate_foreign_and_mismatched_pins_are_rejected(self):
        original = self.manifest.read_text()
        image = next(line.strip() for line in original.splitlines() if line.strip().startswith("image:"))
        for replacement in [image.split("@")[0] + ":latest", "image: example.invalid/image@sha256:" + "a" * 64,
                            image + "\n          " + image, image[:-64] + "a" * 64]:
            with self.subTest(replacement=replacement):
                self.manifest.write_text(original.replace(image, replacement))
                result = self.validate_pin(success=False)
                self.assertNotIn("digest_image=", result.stdout)
        self.manifest.write_text(original.replace(self.legacy_source, "e" * 40))
        self.validate_pin(success=False)

    def test_proposal_rejects_changed_config_without_touching_committed_inputs(self):
        self.capture()
        old = self.manifest.read_bytes(), self.record.read_bytes()
        self.config.write_text("changed after validation\n")
        self.propose(success=False)
        self.assertEqual(old, (self.manifest.read_bytes(), self.record.read_bytes()))
        self.assertFalse((self.root / "proposal").exists())

    def test_canonical_record_requires_valid_provenance_and_matching_config(self):
        self.capture()
        self.propose()
        folder = self.root / "proposal"
        self.config.write_text("changed\n")
        self.validate_pin(folder / "deployment.yaml", folder / "release-prod.json", success=False)

    def test_suite_accepts_first_reviewed_canonical_pin(self):
        self.capture()
        self.propose()
        fixture = self.root / "canonical-checkout"
        for name in (".github/scripts/threat-bot-release.py", ".github/tests/threat_bot_release_test.py", ".github/tests/threat_bot_test_fixture.py", "k8s/threat-bot/configmap.yaml"):
            dest = fixture / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, dest)
        for name in ("deployment.yaml", "release-prod.json"):
            shutil.copyfile(self.root / "proposal" / name, fixture / "k8s/threat-bot" / name)
        tests = ["ReleaseTest." + name for name in unittest.defaultTestLoader.getTestCaseNames(ReleaseTest)
                 if name != self._testMethodName]
        result = subprocess.run(["python3", str(fixture / ".github/tests/threat_bot_release_test.py"), *tests],
                                cwd=fixture, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
