"""Exercise preparation sequencing and failure boundaries without registries or credentials."""
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("prepare_operator", ROOT / "tools/threat-bot-release/prepare_operator.py")
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)


class PreparationTest(unittest.TestCase):
    def fixture(self, root, damage=None, image_id="sha256:" + "c" * 64):
        directory, config = root / "private", root / "configmap.yaml"
        config.write_text("reviewed configmap")
        revision, image_digest = "a" * 40, "sha256:" + "b" * 64
        upstream = {"schema_version": 1, "repository": prepare.release.REPOSITORY, "version": "v1.2.3",
                    "revision": revision, "image": prepare.release.GHCR_IMAGE + "@" + image_digest,
                    "image_digest": image_digest, "platform": "linux/amd64", "workflow": ".github/workflows/release.yml"}
        calls = []

        def runner(stage, command, output=None, env=None):
            calls.append((stage, command, env))
            if damage == stage:
                raise ValueError("injected external failure")
            result = b""
            if stage == "release":
                result = json.dumps({"tagName": "v1.2.3", "isDraft": False, "isPrerelease": False}).encode()
            elif stage == "download":
                (directory / "release-record.json").write_text(json.dumps(upstream))
                (directory / "image-digest.txt").write_text(upstream["image"] + "\n")
            elif stage in ("tag", "main"):
                result = revision.encode()
            elif stage == "inspection":
                result = json.dumps({"Name": prepare.release.GHCR_IMAGE, "Digest": image_digest, "Os": "linux", "Architecture": "amd64",
                                     "Labels": {"org.opencontainers.image.source": "https://github.com/" + prepare.release.REPOSITORY,
                                                "org.opencontainers.image.version": "v1.2.3", "org.opencontainers.image.revision": revision}}).encode()
            elif stage in ("record-attestation", "image-attestation"):
                result = b'[{"verified_fixture": true}]'
            elif stage == "trivy-version":
                result = b'{"Version":"0.76.2"}'
            elif stage in ("scan-full", "scan-policy"):
                report = {"SchemaVersion": 2, "ArtifactName": upstream["image"], "ArtifactType": "container_image", "Results": []}
                if damage == "secret":
                    report["Results"] = [{"Secrets": [{"Severity": "LOW"}]}]
                if damage == "other-image":
                    report["ArtifactName"] = "attacker.example/other:latest"
                Path(command[command.index("--output") + 1]).write_text(json.dumps(report))
            elif stage == "image-id":
                result = image_id.encode()
            elif stage == "extract-config":
                result = b"publish:\n  site_url: https://example.org\n"
            elif stage == "offline-version":
                result = ("threat-bot v1.2.3 (" + revision + ")\n").encode()
            elif stage == "offline-config":
                result = (prepare.CONFIG_SUCCESS + "\n").encode()
            if output:
                output.write_bytes(result)
            return result

        args = SimpleNamespace(version="v1.2.3", config=config, evidence_directory=directory)
        identity = lambda _config: ("d" * 40, "user:operator@example.org")
        return args, runner, identity, calls

    def test_seals_actual_target_checks_before_any_registry_write(self):
        with tempfile.TemporaryDirectory() as name:
            args, run, identity, calls = self.fixture(Path(name))
            seal = prepare.prepare(args, run=run, identity=identity)
            proof = json.loads((args.evidence_directory / "source-proof.json").read_text())
            self.assertEqual(seal, prepare.release.digest(args.evidence_directory / "source-proof.json"))
            self.assertEqual(proof["revision"], "a" * 40)
            self.assertEqual(proof["infrastructure_sha"], "d" * 40)
            self.assertEqual(set(proof["reports"]), set(prepare.release.OPERATOR_EVIDENCE) - {"source-proof.json", "mirror-inspection.json"})
            self.assertEqual(args.evidence_directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual((args.evidence_directory / "operator-identity.json").stat().st_mode & 0o777, 0o600)
            stages = [item[0] for item in calls]
            self.assertLess(stages.index("record-attestation"), stages.index("inspection"))
            self.assertLess(stages.index("image-attestation"), stages.index("scan-full"))
            self.assertLess(stages.index("scan-policy"), stages.index("pull"))
            for stage, command, env in calls:
                self.assertNotIn("copy", command)
                self.assertNotIn("print-access-token", command)
                self.assertNotIn("push", command)
                if stage in ("image-attestation", "inspection", "scan-full", "pull"):
                    self.assertEqual(env["DOCKER_CONFIG"], str(args.evidence_directory.resolve() / "anonymous-registry"))
                    self.assertEqual(json.loads(Path(env["REGISTRY_AUTH_FILE"]).read_text()), {"auths": {}})
                if stage.startswith("offline-"):
                    self.assertIn("--network=none", command)
                    self.assertIn("--read-only", command)
                    self.assertIn("--user=1000:1000", command)
                    self.assertIn("--cap-drop=ALL", command)
                    self.assertIn("--http-proxy=false", command)
                    self.assertIn("--pull=never", command)
                if stage in ("scan-full", "scan-policy"):
                    self.assertEqual(command[command.index("--image-config-scanners") + 1], "secret")
                    self.assertEqual(command[command.index("--ignorefile") + 1], "/dev/null")
                if stage.endswith("attestation"):
                    self.assertIn("refs/heads/main", command)
                    self.assertIn("--deny-self-hosted-runners", command)
                    self.assertIn("--source-digest", command)
                    self.assertIn("a" * 40, command)

    def test_normalizes_only_valid_bare_podman_ids_for_immutable_smoke_runs(self):
        # Exact bare .Id returned by installed Podman for the reviewed release.
        bare_id = "1cab9a8158f43ff1f4badb6ccca4775074637963ef7a1c31371342477f88ced7"
        for observed in (bare_id, "sha256:" + bare_id):
            with self.subTest(observed=observed), tempfile.TemporaryDirectory() as name:
                args, run, identity, calls = self.fixture(Path(name), image_id=observed)
                prepare.prepare(args, run=run, identity=identity)
                commands = [command for stage, command, _env in calls if stage.startswith("offline-")]
                self.assertEqual(len(commands), 2)
                for command in commands:
                    self.assertIn("sha256:" + bare_id, command)
                    self.assertIn("--pull=never", command)

    def test_malformed_local_image_identity_never_runs_the_candidate_or_seals_evidence(self):
        for observed in ("c" * 63, "C" * 64, "sha256:" + "c" * 63, "sha512:" + "c" * 64, "threat-bot:latest", ""):
            with self.subTest(observed=observed), tempfile.TemporaryDirectory() as name:
                args, run, identity, calls = self.fixture(Path(name), image_id=observed)
                with self.assertRaisesRegex(ValueError, "immutable local image ID"):
                    prepare.prepare(args, run=run, identity=identity)
                self.assertFalse((args.evidence_directory / "source-proof.json").exists())
                self.assertFalse(any(stage.startswith("offline-") for stage, _command, _env in calls))

    def test_failed_provenance_scan_or_smoke_check_never_creates_a_preparation_seal(self):
        for damage in ("record-attestation", "image-attestation", "scan-policy", "secret", "other-image", "offline-config"):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as name:
                args, run, identity, calls = self.fixture(Path(name), damage)
                with self.assertRaises(ValueError):
                    prepare.prepare(args, run=run, identity=identity)
                self.assertFalse((args.evidence_directory / "source-proof.json").exists())
                if damage in ("scan-policy", "secret", "other-image"):
                    self.assertNotIn("pull", [item[0] for item in calls])

    def test_rejects_unstable_version_existing_output_and_private_output_in_repo_before_external_calls(self):
        for damage in ("version", "existing", "repo"):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as name:
                args, run, identity, calls = self.fixture(Path(name))
                if damage == "version":
                    args.version = "latest"
                elif damage == "existing":
                    args.evidence_directory.mkdir()
                else:
                    args.evidence_directory = ROOT / "private-operator-evidence"
                with self.assertRaises(ValueError):
                    prepare.prepare(args, run=run, identity=identity)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
