import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from threat_bot_test_fixture import historical_pair


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/threat-bot-release.py"
spec = importlib.util.spec_from_file_location("release", SCRIPT)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
EVIDENCE = (
    "release-record.json", "image-digest.txt", "release-record-attestation.json",
    "image-attestation.json", "inspection.json", "mirror-inspection.json",
    "trivy-full.json", "trivy-policy.json", "offline-version.txt",
    "offline-config.txt", "source-proof.json", "operator-identity.json", "tool-versions.json",
)


class OperatorReleaseTest(unittest.TestCase):
    def candidate(self):
        digest = "sha256:" + "b" * 64
        return {
            "schema_version": 3,
            "source": {"repository": "CraftedSignal/threat-bot", "sha": "a" * 40},
            "upstream": {"schema_version": 1, "repository": "CraftedSignal/threat-bot", "version": "v0.1.0", "revision": "a" * 40,
                         "image": "ghcr.io/craftedsignal/threat-bot@" + digest, "image_digest": digest,
                         "platform": "linux/amd64", "workflow": ".github/workflows/release.yml"},
            "validator": {"kind": "local-operator", "repository": "CraftedSignal/infrastructure", "sha": "c" * 40,
                          "principal_kind": "user", "principal_sha256": hashlib.sha256(b"user:operator@example.org").hexdigest(),
                          "validated_at": "2026-11-15T10:00:00Z",
                          "evidence": {name: "d" * 64 for name in EVIDENCE}},
            "config_sha256": hashlib.sha256(b"reviewed config\n").hexdigest(),
        }

    def test_operator_proposal_and_pin_preserve_the_real_upstream_tuple(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, candidate = root / "config.yaml", root / "candidate.json"
            config.write_text("reviewed config\n")
            candidate.write_text(json.dumps(self.candidate()))
            output = root / "proposal"
            command = ["python3", str(SCRIPT), "propose", "--candidate", str(candidate), "--config", str(config),
                       "--manifest", str(historical_pair(root / "historical", ROOT).manifest), "--record", str(ROOT / "k8s/threat-bot/release-prod.json"),
                       "--output-directory", str(output), "--digest", "sha256:" + "b" * 64]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads((output / "release-prod.json").read_text())
            self.assertNotIn("run_id", record["validator"])
            self.assertEqual(record["validator"], self.candidate()["validator"])
            check = ["python3", str(SCRIPT), "validate-pin", "--require-ghcr", "--require-canonical", "--config", str(config),
                     "--manifest", str(output / "deployment.yaml"), "--record", str(output / "release-prod.json")]
            self.assertEqual(subprocess.run(check, capture_output=True).returncode, 0)
            manifest = output / "deployment.yaml"
            original_manifest = manifest.read_text()
            version_line = '        app.kubernetes.io/version: "' + "a" * 40 + '"\n'
            self.assertEqual(original_manifest.count(version_line), 1)
            manifest.write_text(original_manifest.replace(version_line, version_line.replace("a" * 40, "e" * 40)))
            self.assertNotEqual(subprocess.run(check, capture_output=True).returncode, 0)
            manifest.write_text(original_manifest)
            record["image"]["digest"] = "sha256:" + "f" * 64
            (output / "release-prod.json").write_text(json.dumps(record))
            manifest = output / "deployment.yaml"
            manifest.write_text(manifest.read_text().replace("sha256:" + "b" * 64, "sha256:" + "f" * 64))
            self.assertNotEqual(subprocess.run(check, capture_output=True).returncode, 0)

    def test_operator_identity_cannot_impersonate_hosted_or_omit_evidence(self):
        cases = [
            ("kind", "github-actions"), ("principal", "user:operator@example.org"),
            ("principal_kind", "serviceAccount"), ("principal_sha256", "not-a-hash"),
            ("sha", "main"), ("validated_at", "2026-02-30T10:00:00Z"),
            ("validated_at", "2026-11-15T10:00:00+02:00"), ("run_id", "123"),
            ("evidence", {}), ("evidence", {name: "invalid" for name in EVIDENCE}),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                candidate = self.candidate()
                candidate["validator"][key] = value
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    release.validate(candidate)

    def test_hosted_schema_still_requires_its_genuine_run_identity(self):
        candidate = self.candidate()
        candidate["schema_version"] = 2
        candidate["validator"] = {"repository": "CraftedSignal/infrastructure", "sha": "c" * 40}
        with self.assertRaises((ValueError, KeyError)):
            release.validate(candidate)

    def test_operator_record_cannot_change_platform_repository_or_publisher_workflow(self):
        for key, value in [("platform", "linux/arm64"), ("repository", "CraftedSignal/ti-bot"), ("workflow", ".github/workflows/other.yml")]:
            with self.subTest(key=key):
                candidate = copy.deepcopy(self.candidate())
                candidate["upstream"][key] = value
                with self.assertRaises(ValueError):
                    release.validate(candidate)

    def capture_fixture(self, root):
        repo, evidence, commands = root / "repo", root / "evidence", root / "commands"
        script = repo / ".github/scripts/threat-bot-release.py"
        script.parent.mkdir(parents=True)
        script.write_bytes(SCRIPT.read_bytes())
        helper = repo / "tools/threat-bot-recovery/reader_floor.py"
        helper.parent.mkdir(parents=True)
        helper.write_bytes((ROOT / "tools/threat-bot-recovery/reader_floor.py").read_bytes())
        config = repo / "config.yaml"
        config.write_text("reviewed config\n")
        for command in (["git", "init", "-q", str(repo)], ["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/CraftedSignal/infrastructure.git"],
                        ["git", "-C", str(repo), "add", "."], ["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "commit", "-qm", "fixture"]):
            subprocess.run(command, check=True, capture_output=True)
        revision = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        evidence.mkdir(mode=0o700)
        upstream = self.candidate()["upstream"]
        labels = {"org.opencontainers.image.source": "https://github.com/CraftedSignal/threat-bot", "org.opencontainers.image.version": "v0.1.0", "org.opencontainers.image.revision": "a" * 40}
        inspection = {"Digest": upstream["image_digest"], "Architecture": "amd64", "Os": "linux", "Labels": labels}
        values = {"release-record.json": upstream, "inspection.json": dict(inspection, Name=release.GHCR_IMAGE),
                  "mirror-inspection.json": dict(inspection, Name=release.IMAGE), "trivy-full.json": {"SchemaVersion": 2, "ArtifactName": upstream["image"], "ArtifactType": "container_image", "Results": []},
                  "trivy-policy.json": {"SchemaVersion": 2, "ArtifactName": upstream["image"], "ArtifactType": "container_image", "Results": []},
                  "tool-versions.json": {"trivy": {"Version": "0.76.2"}},
                  "release-record-attestation.json": [{"verified_fixture": True}], "image-attestation.json": [{"verified_fixture": True}]}
        for name, value in values.items():
            (evidence / name).write_text(json.dumps(value))
        (evidence / "image-digest.txt").write_text(upstream["image"] + "\n")
        (evidence / "offline-version.txt").write_text("threat-bot v0.1.0 (" + "a" * 40 + ")\n")
        (evidence / "offline-config.txt").write_text("Configuration valid for run (offline; remote access and model availability not checked)\n")
        (evidence / "operator-identity.json").write_text(json.dumps({"principal": "user:operator@example.org", "infrastructure_sha": revision, "observed_at": "2026-11-15T10:00:00Z"}))
        (evidence / "operator-identity.json").chmod(0o600)
        reports = {name: hashlib.sha256((evidence / name).read_bytes()).hexdigest() for name in EVIDENCE if name not in ("source-proof.json", "mirror-inspection.json")}
        proof = {"repository": "CraftedSignal/threat-bot", "tag": "v0.1.0", "revision": "a" * 40, "tag_sha": "a" * 40, "main_sha": "a" * 40,
                 "main_contains_revision": True, "infrastructure_sha": revision, "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(), "reports": reports}
        (evidence / "source-proof.json").write_text(json.dumps(proof))
        commands.mkdir()
        principal = commands / "gcloud"
        principal.write_text("#!/bin/sh\nif [ \"$1\" = auth ]; then printf 'operator@example.org\\n'; else printf '(unset)\\n'; fi\n")
        principal.chmod(0o700)
        environment = dict(os.environ, PATH=str(commands) + os.pathsep + os.environ["PATH"], HUMAN_OPERATOR_EMAIL="operator@example.org")
        bundle = root / "candidate"
        args = ["python3", str(script), "capture-ghcr-operator", "--version", "v0.1.0", "--source-sha", "a" * 40,
                "--config", str(config), "--bundle", str(bundle), "--evidence-directory", str(evidence),
                "--preparation-sha256", hashlib.sha256((evidence / "source-proof.json").read_bytes()).hexdigest()]
        return args, environment, repo, evidence, principal, bundle, revision

    def test_manual_reader_upstream2_survives_operator_capture_proposal_and_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args, env, repo, evidence, _principal, bundle, _revision = self.capture_fixture(root)
            env.pop("GITHUB_OUTPUT", None)
            path = evidence / "release-record.json"
            upstream = json.loads(path.read_text())
            upstream.update(schema_version=2, reader_protocols=["manual-editorial-publication-v1"])
            path.write_text(json.dumps(upstream))
            proof_path = evidence / "source-proof.json"
            proof = json.loads(proof_path.read_text())
            proof["reports"]["release-record.json"] = hashlib.sha256(path.read_bytes()).hexdigest()
            proof_path.write_text(json.dumps(proof))
            args[-1] = hashlib.sha256(proof_path.read_bytes()).hexdigest()
            result = subprocess.run(args, capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            candidate_path = bundle / "candidate.json"
            candidate = json.loads(candidate_path.read_text())
            self.assertEqual(candidate["schema_version"], 3)
            self.assertEqual(candidate["upstream"], upstream)
            self.assertEqual(candidate_path.read_bytes(), release.json_bytes(candidate))
            output = root / "proposal"
            result = subprocess.run(["python3", str(SCRIPT), "propose", "--candidate", str(candidate_path),
                                     "--config", str(repo / "config.yaml"),
                                     "--manifest", str(historical_pair(root / "historical", ROOT).manifest),
                                     "--record", str(ROOT / "k8s/threat-bot/release-prod.json"),
                                     "--output-directory", str(output), "--digest", upstream["image_digest"]],
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            proposal = json.loads((output / "release-prod.json").read_text())
            self.assertEqual(proposal["schema_version"], 3)
            self.assertEqual(proposal["upstream"], upstream)
            check = ["python3", str(SCRIPT), "validate-pin", "--require-ghcr", "--require-canonical",
                     "--require-manual-reader", "--config", str(repo / "config.yaml"),
                     "--manifest", str(output / "deployment.yaml"), "--record", str(output / "release-prod.json")]
            expected = "image_digest=" + upstream["image_digest"] + "\ndigest_image=" + release.IMAGE + "@" + upstream["image_digest"] + "\n"
            result = subprocess.run(check, capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)
            runner_output = root / "runner-output"
            prefix = "existing=preserved\n"
            runner_output.write_text(prefix)
            hosted_env = dict(env, GITHUB_OUTPUT=str(runner_output))
            result = subprocess.run(check, capture_output=True, text=True, env=hosted_env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(runner_output.read_text(), prefix + expected)
            proposal["upstream"]["reader_protocols"] = ["unsupported-reader"]
            (output / "release-prod.json").write_text(json.dumps(proposal))
            for output_env in (env, hosted_env):
                result = subprocess.run(check, capture_output=True, text=True, env=output_env)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("manual reader", result.stderr)
                self.assertEqual(runner_output.read_text(), prefix + expected)

    def test_floor_release_operator_capture_proposal_and_required_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args, env, repo, evidence, _principal, bundle, _revision = self.capture_fixture(root)
            env.pop("GITHUB_OUTPUT", None)
            upstream_path = evidence / "release-record.json"
            upstream = json.loads(upstream_path.read_text())
            upstream.update(schema_version=2, reader_protocols=["manual-editorial-publication-v1"])
            upstream_path.write_text(json.dumps(upstream))
            image = release.IMAGE + "@" + upstream["image_digest"]
            binding = dict(contract="manual-editorial-floor-instance-v1", expected_image=image, pvc_name="ti-bot-data",
                           pvc_uid="22222222-2222-4222-8222-222222222222", database_path="/app/data/data.db")
            config = repo / "config.yaml"
            config.write_text("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ti-bot-config\n  namespace: ti-bot\ndata:\n  manual-publication-floor.json: |\n    " + json.dumps(binding) + "\n")
            subprocess.run(["git", "-C", str(repo), "add", "config.yaml"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "commit", "-qm", "reviewed floor configuration"], check=True, capture_output=True)
            revision = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            identity_path = evidence / "operator-identity.json"
            identity = json.loads(identity_path.read_text())
            identity["infrastructure_sha"] = revision
            identity_path.write_text(json.dumps(identity))
            proof_path = evidence / "source-proof.json"
            proof = json.loads(proof_path.read_text())
            proof["infrastructure_sha"] = revision
            proof["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
            proof["reports"] = {name: hashlib.sha256((evidence / name).read_bytes()).hexdigest() for name in EVIDENCE if name not in ("source-proof.json", "mirror-inspection.json")}
            proof_path.write_text(json.dumps(proof))
            args[-1] = hashlib.sha256(proof_path.read_bytes()).hexdigest()
            captured = subprocess.run(args, capture_output=True, text=True, env=env)
            self.assertEqual(captured.returncode, 0, captured.stderr)
            manifest = root / "deployment.yaml"
            original = historical_pair(root / "historical", ROOT).manifest.read_text()
            current = json.loads((ROOT / "k8s/threat-bot/release-prod.json").read_text())["image"]
            manifest.write_text(original.replace("      containers:\n", "      initContainers:\n        - name: publication-reader-floor\n          image: " + current["repository"] + "@" + current["digest"] + "\n      containers:\n", 1))
            output = root / "floor-proposal"
            proposed = subprocess.run(["python3", str(SCRIPT), "propose", "--candidate", str(bundle / "candidate.json"),
                "--config", str(config), "--manifest", str(manifest), "--record", str(ROOT / "k8s/threat-bot/release-prod.json"),
                "--digest", upstream["image_digest"], "--output-directory", str(output)], capture_output=True, text=True, env=env)
            self.assertEqual(proposed.returncode, 0, proposed.stderr)
            self.assertEqual(json.loads((output / "release-prod.json").read_text())["schema_version"], 3)
            check = ["python3", str(SCRIPT), "validate-pin", "--require-canonical", "--require-ghcr", "--require-reader-floor-layout",
                "--manifest", str(output / "deployment.yaml"), "--record", str(output / "release-prod.json"), "--config", str(config)]
            checked = subprocess.run(check, capture_output=True, text=True, env=env)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            expected = "image_digest=" + upstream["image_digest"] + "\ndigest_image=" + image + "\n"
            self.assertEqual(checked.stdout, expected)
            runner_output = root / "floor-runner-output"
            prefix = "existing=preserved\n"
            runner_output.write_text(prefix)
            hosted_env = dict(env, GITHUB_OUTPUT=str(runner_output))
            checked = subprocess.run(check, capture_output=True, text=True, env=hosted_env)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertEqual(checked.stdout, "")
            self.assertEqual(runner_output.read_text(), prefix + expected)
            manifest = output / "deployment.yaml"
            manifest.write_text(manifest.read_text().replace(image, release.IMAGE + "@sha256:" + "e" * 64, 1))
            for environment in (env, hosted_env):
                checked = subprocess.run(check, capture_output=True, text=True, env=environment)
                self.assertNotEqual(checked.returncode, 0)
                self.assertEqual(checked.stdout, "")
                self.assertEqual(runner_output.read_text(), prefix + expected)

    def test_operator_capture_projects_upstream_without_disclosing_extra_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            args, env, _repo, evidence, _principal, bundle, _revision = self.capture_fixture(Path(directory))
            record_path = evidence / "release-record.json"
            record = json.loads(record_path.read_text())
            record["unexpected"] = {"internal": "PRIVATE-OPERATOR-UPSTREAM-FIELD"}
            record_path.write_text(json.dumps(record))
            proof_path = evidence / "source-proof.json"
            proof = json.loads(proof_path.read_text())
            proof["reports"]["release-record.json"] = hashlib.sha256(record_path.read_bytes()).hexdigest()
            proof_path.write_text(json.dumps(proof))
            args[-1] = hashlib.sha256(proof_path.read_bytes()).hexdigest()
            result = subprocess.run(args, capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("PRIVATE-OPERATOR-UPSTREAM-FIELD", (bundle / "candidate.json").read_text())
            self.assertNotIn("unexpected", json.loads((bundle / "candidate.json").read_text())["upstream"])

    def test_capture_records_actual_clean_tooling_identity_without_hosted_run(self):
        with tempfile.TemporaryDirectory() as directory:
            args, env, _repo, _evidence, _principal, bundle, revision = self.capture_fixture(Path(directory))
            result = subprocess.run(args, capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            candidate = json.loads((bundle / "candidate.json").read_text())
            self.assertEqual(candidate["schema_version"], 3)
            self.assertEqual(candidate["validator"]["sha"], revision)
            self.assertEqual(candidate["validator"]["principal_kind"], "user")
            self.assertEqual(candidate["validator"]["principal_sha256"], hashlib.sha256(b"user:operator@example.org").hexdigest())
            self.assertNotIn("operator@example.org", (bundle / "candidate.json").read_text())
            self.assertEqual(candidate["validator"]["validated_at"], "2026-11-15T10:00:00Z")
            self.assertNotIn("run_id", candidate["validator"])
            self.assertEqual(set(candidate["validator"]["evidence"]), set(EVIDENCE))

    def test_persistent_credential_override_cannot_hide_behind_the_expected_active_user(self):
        with tempfile.TemporaryDirectory() as directory:
            args, env, _repo, _evidence, principal, bundle, _revision = self.capture_fixture(Path(directory))
            principal.write_text("#!/bin/sh\n"
                                 "if [ \"$1\" = auth ]; then printf 'operator@example.org\\n';\n"
                                 "elif [ \"$3\" = auth/credential_file_override ]; then printf '/private/fixture/alternate-credentials.json\\n';\n"
                                 "else printf '(unset)\\n'; fi\n")
            result = subprocess.run(args, capture_output=True, text=True, env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires the direct human credential", result.stderr)
            self.assertFalse(bundle.exists(), "active stored account must not conceal a credential override")

    def test_capture_rejects_dirty_identity_tampering_wrong_mirror_and_scan_findings(self):
        for damage in ("dirty", "principal", "tamper", "mirror", "vulnerability", "secret", "fake-run", "missing-operator", "identity", "exposed-identity"):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as directory:
                args, env, repo, evidence, principal, bundle, _revision = self.capture_fixture(Path(directory))
                if damage == "dirty":
                    (repo / "config.yaml").write_text("changed after validation\n")
                elif damage == "principal":
                    principal.write_text("#!/bin/sh\nprintf 'unapproved@example.org\\n'\n")
                elif damage == "missing-operator":
                    env.pop("HUMAN_OPERATOR_EMAIL")
                elif damage == "exposed-identity":
                    (evidence / "operator-identity.json").chmod(0o644)
                elif damage == "identity":
                    (evidence / "operator-identity.json").write_text(json.dumps({"principal": "user:other@example.org", "infrastructure_sha": "c" * 40, "observed_at": "2026-11-15T10:00:00Z"}))
                elif damage == "tamper":
                    (evidence / "offline-config.txt").write_text("replacement evidence")
                elif damage == "mirror":
                    value = json.loads((evidence / "mirror-inspection.json").read_text())
                    value["Digest"] = "sha256:" + "f" * 64
                    (evidence / "mirror-inspection.json").write_text(json.dumps(value))
                elif damage in ("vulnerability", "secret"):
                    finding = {"Vulnerabilities": [{"Severity": "HIGH", "FixedVersion": "1.2.3"}]} if damage == "vulnerability" else {"Secrets": [{"Severity": "LOW"}]}
                    (evidence / "trivy-full.json").write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": self.candidate()["upstream"]["image"], "ArtifactType": "container_image", "Results": [finding]}))
                    proof = json.loads((evidence / "source-proof.json").read_text())
                    proof["reports"]["trivy-full.json"] = hashlib.sha256((evidence / "trivy-full.json").read_bytes()).hexdigest()
                    (evidence / "source-proof.json").write_text(json.dumps(proof))
                    args[-1] = hashlib.sha256((evidence / "source-proof.json").read_bytes()).hexdigest()
                else:
                    args += ["--run-id", "123"]
                result = subprocess.run(args, capture_output=True, text=True, env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(bundle.exists(), "invalid operator approval produced a sealed candidate")


if __name__ == "__main__":
    unittest.main()
