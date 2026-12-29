"""Exercise published release identity and digest preservation without cloud access."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock
from threat_bot_test_fixture import historical_pair

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/threat-bot-release.py"
GHCR = "ghcr.io/craftedsignal/threat-bot"
AR = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot"


def run_cli(*args, **kwargs):
    # CLI assertions inspect stdout; do not write into the parent Actions step.
    env = os.environ.copy()
    env.pop("GITHUB_OUTPUT", None)
    return subprocess.run(*args, env=env, **kwargs)


class GHCRReleaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.historical = historical_pair(self.root / "historical", ROOT)
        self.config = self.root / "config.yaml"
        self.config.write_text("reviewed production config\n")
        self.revision = "a" * 40
        self.digest = "sha256:" + "b" * 64
        self.version = "v0.1.0"
        self.record = {
            "schema_version": 1, "repository": "CraftedSignal/threat-bot",
            "version": "v0.1.0", "revision": self.revision,
            "image": GHCR + "@" + self.digest, "image_digest": self.digest,
            "platform": "linux/amd64", "workflow": ".github/workflows/release.yml",
        }
        self.inspection = {
            "Digest": self.digest, "Architecture": "amd64", "Os": "linux",
            "Labels": {"org.opencontainers.image.source": "https://github.com/CraftedSignal/threat-bot",
                       "org.opencontainers.image.revision": self.revision,
                       "org.opencontainers.image.version": "v0.1.0"},
        }
        self.bundle = self.root / "candidate"

    def capture(self, *, success=True, configuration_revision=None):
        record, inspection = self.root / "release-record.json", self.root / "inspection.json"
        record.write_text(json.dumps(self.record))
        inspection.write_text(json.dumps(self.inspection))
        command = [
            "python3", str(SCRIPT), "capture-ghcr", "--release-record", str(record),
            "--inspection", str(inspection), "--version", self.version, "--source-sha", self.revision,
            "--config", str(self.config), "--bundle", str(self.bundle),
            "--infrastructure-sha", "c" * 40, "--run-id", "123",
        ]
        if configuration_revision is not None:
            command += ["--configuration-revision", configuration_revision]
        result = run_cli(command, text=True, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def manual_reader_proposal(self, output):
        command = ["python3", str(SCRIPT), "propose", "--candidate", str(self.bundle / "candidate.json"),
                   "--config", str(self.config), "--manifest", str(self.historical.manifest),
                   "--record", str(ROOT / "k8s/threat-bot/release-prod.json"), "--digest", self.digest,
                   "--output-directory", str(output)]
        if "configuration" in json.loads((self.bundle / "candidate.json").read_text()):
            command += ["--current-config", str(self.historical.config)]
        result = run_cli(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return ["python3", str(SCRIPT), "validate-pin", "--require-canonical", "--require-ghcr",
                "--config", str(self.config), "--manifest", str(output / "deployment.yaml"),
                "--record", str(output / "release-prod.json")]

    def test_manual_reader_upstream2_survives_hosted_cli_chain(self):
        self.record.update(schema_version=2, reader_protocols=["manual-editorial-publication-v1"])
        self.capture(configuration_revision="d" * 40)
        candidate_path = self.bundle / "candidate.json"
        candidate = json.loads(candidate_path.read_text())
        self.assertEqual(candidate["schema_version"], 2)
        self.assertEqual(candidate["upstream"], self.record)
        self.assertEqual(candidate_path.read_bytes(), (json.dumps(candidate, indent=2, sort_keys=True) + "\n").encode())
        self.assertEqual((self.bundle / "configmap.yaml").read_bytes(), self.config.read_bytes())
        resolve = run_cli(["python3", str(SCRIPT), "resolve-ghcr", "--release-record",
                           str(self.root / "release-record.json"), "--version", "v0.1.0",
                           "--source-sha", self.revision], capture_output=True, text=True)
        self.assertEqual(resolve.returncode, 0, resolve.stderr)
        self.assertEqual(resolve.stdout, "ghcr_image=" + self.record["image"] + "\nimage_digest=" + self.digest + "\n")
        checksum = hashlib.sha256((self.bundle / "checksums.sha256").read_bytes()).hexdigest()
        verified = run_cli(["python3", str(SCRIPT), "verify", "--bundle", str(self.bundle),
                            "--checksums-sha256", checksum, "--source-sha", self.revision,
                            "--infrastructure-sha", "c" * 40, "--image-id", self.digest], capture_output=True, text=True)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        output = self.root / "manual-reader-proposal"
        pin = self.manual_reader_proposal(output)
        proposal_path = output / "release-prod.json"
        proposal = json.loads(proposal_path.read_text())
        self.assertEqual(proposal["schema_version"], 2)
        self.assertEqual(proposal["upstream"], self.record)
        self.assertEqual(proposal_path.read_bytes(), (json.dumps(proposal, indent=2, sort_keys=True) + "\n").encode())
        expected = "image_digest=" + self.digest + "\ndigest_image=" + AR + "@" + self.digest + "\n"
        for command in (pin, pin + ["--require-manual-reader"]):
            result = run_cli(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)
        proposal["upstream"]["reader_protocols"] = ["unknown-reader"]
        proposal_path.write_text(json.dumps(proposal))
        self.assertNotEqual(run_cli(pin, capture_output=True).returncode, 0)

    def test_manual_reader_schema1_claim_is_sanitized_and_never_grants_authority(self):
        self.record["reader_protocols"] = ["manual-editorial-publication-v1"]
        self.record["supports_manual_reader"] = True
        self.capture()
        candidate = json.loads((self.bundle / "candidate.json").read_text())
        self.assertNotIn("reader_protocols", candidate["upstream"])
        self.assertNotIn("supports_manual_reader", candidate["upstream"])
        output = self.root / "historical-reader-claim"
        pin = self.manual_reader_proposal(output)
        self.assertEqual(run_cli(pin, capture_output=True).returncode, 0)
        for forged in (False, True):
            if forged:
                path = output / "release-prod.json"
                value = json.loads(path.read_text())
                value["upstream"]["reader_protocols"] = ["manual-editorial-publication-v1"]
                path.write_text(json.dumps(value))
            result = run_cli(pin + ["--require-manual-reader"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manual reader", result.stderr.lower())

    def test_manual_reader_new_declaration_rejects_malformed_unknown_and_boolean_claims(self):
        valid = dict(self.record, schema_version=2, reader_protocols=["manual-editorial-publication-v1"])
        cases = []
        missing = dict(valid)
        del missing["reader_protocols"]
        cases.append(("missing", missing))
        for value in (None, True, False, "manual-editorial-publication-v1", [],
                      ["manual-editorial-publication-v1", "manual-editorial-publication-v1"],
                      ["unknown-reader"], ["manual-editorial-publication-v1", "unknown-reader"], [True], [{}]):
            cases.append(("protocols=" + repr(value), dict(valid, reader_protocols=value)))
        for key in ("supports_manual_reader", "unexpected"):
            cases.append((key, dict(valid, **{key: True})))
        for version in (True, False, 2.0, "2", 0, 3, None):
            cases.append(("schema=" + repr(version), dict(valid, schema_version=version)))
        for index, (name, value) in enumerate(cases):
            with self.subTest(case=name):
                self.record = value
                self.bundle = self.root / ("invalid-declaration-" + str(index))
                record_path = self.root / "invalid-release.json"
                record_path.write_text(json.dumps(value))
                resolved = run_cli(["python3", str(SCRIPT), "resolve-ghcr", "--release-record", str(record_path),
                                    "--version", "v0.1.0", "--source-sha", self.revision], capture_output=True, text=True)
                self.assertNotEqual(resolved.returncode, 0, resolved.stdout)
                self.capture(success=False)
                self.assertFalse(self.bundle.exists())

    def test_docker_inspection_normalizes_the_exact_immutable_release_reference(self):
        raw = self.root / "docker-inspection.json"
        normalized = self.root / "inspection.json"
        raw.write_text(json.dumps([{
            "Architecture": "amd64", "Os": "linux", "Config": {"Labels": self.inspection["Labels"]},
        }]))
        command = ["python3", str(SCRIPT), "normalize-docker-inspection", "--image",
                   self.record["image"], "--inspection", str(raw), "--output", str(normalized)]
        result = run_cli(command, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(normalized.read_text()), {
            "Name": GHCR, **self.inspection,
        })

        normalized.unlink()
        command[command.index(self.record["image"])] = "ghcr.io/attacker/threat-bot@" + self.digest
        result = run_cli(command, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(normalized.exists())

    def test_capture_binds_published_version_revision_and_digest_without_rebuilding(self):
        self.capture()
        candidate = json.loads((self.bundle / "candidate.json").read_text())
        self.assertEqual(candidate["schema_version"], 2)
        self.assertEqual(candidate["upstream"], self.record)
        self.assertEqual(candidate["source"], {"repository": "CraftedSignal/threat-bot", "sha": self.revision})
        self.assertEqual(candidate["config_sha256"], hashlib.sha256(self.config.read_bytes()).hexdigest())
        self.assertNotIn("docker", candidate, "Importer must not claim it built this image")

    def test_sealed_configuration_is_transferred_and_proposed_with_the_matching_pin(self):
        self.capture(configuration_revision="d" * 40)
        candidate = json.loads((self.bundle / "candidate.json").read_text())
        self.assertEqual(candidate["configuration"], {"repository": "CraftedSignal/infrastructure",
                         "revision": "d" * 40, "path": "k8s/threat-bot/configmap.yaml"})
        sealed = self.bundle / "configmap.yaml"
        self.assertEqual(sealed.read_bytes(), self.config.read_bytes())
        checksum = hashlib.sha256((self.bundle / "checksums.sha256").read_bytes()).hexdigest()
        verify = ["python3", str(SCRIPT), "verify", "--bundle", str(self.bundle), "--checksums-sha256", checksum,
                  "--source-sha", self.revision, "--infrastructure-sha", "c" * 40, "--image-id", self.digest]
        self.assertEqual(run_cli(verify, capture_output=True).returncode, 0)
        output = self.root / "configuration-proposal"
        propose = ["python3", str(SCRIPT), "propose", "--candidate", str(self.bundle / "candidate.json"),
                   "--config", str(sealed), "--current-config", str(self.historical.config),
                   "--manifest", str(self.historical.manifest),
                   "--record", str(ROOT / "k8s/threat-bot/release-prod.json"), "--digest", self.digest,
                   "--output-directory", str(output)]
        result = run_cli(propose, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((output / "configmap.yaml").read_bytes(), self.config.read_bytes())
        self.assertIn("a/k8s/threat-bot/configmap.yaml", (output / "threat-bot-release.patch").read_text())
        pin = ["python3", str(SCRIPT), "validate-pin", "--require-canonical", "--require-ghcr",
               "--manifest", str(output / "deployment.yaml"), "--record", str(output / "release-prod.json"),
               "--config", str(output / "configmap.yaml")]
        self.assertEqual(run_cli(pin, capture_output=True).returncode, 0)
        (output / "configmap.yaml").write_text("unvalidated configuration\n")
        self.assertNotEqual(run_cli(pin, capture_output=True).returncode, 0)
        sealed.write_text("tampered transfer\n")
        self.assertNotEqual(run_cli(verify, capture_output=True).returncode, 0)
        self.assertNotEqual(run_cli(propose, capture_output=True).returncode, 0)

    def test_default_hosted_path_seals_the_current_main_configuration_too(self):
        staged = self.root / "main-configmap.yaml"
        result = run_cli(["python3", str(SCRIPT), "stage-configuration", "--configuration-revision", "",
                          "--infrastructure-sha", "c" * 40, "--output", str(staged)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "revision=" + "c" * 40)
        self.config = staged
        published = json.loads((ROOT / "k8s/threat-bot/release-prod.json").read_text())
        self.record = published["upstream"]
        self.revision, self.digest = self.record["revision"], self.record["image_digest"]
        self.version = self.record["version"]
        self.inspection["Digest"] = self.digest
        self.inspection["Labels"].update({"org.opencontainers.image.revision": self.revision,
                                           "org.opencontainers.image.version": self.version})
        self.capture(configuration_revision=result.stdout.strip().removeprefix("revision="))
        candidate = json.loads((self.bundle / "candidate.json").read_text())
        self.assertEqual(candidate["configuration"]["revision"], candidate["validator"]["sha"])
        self.assertEqual((self.bundle / "configmap.yaml").read_bytes(), (ROOT / "k8s/threat-bot/configmap.yaml").read_bytes())

    def test_unknown_upstream_fields_never_enter_candidate_or_proposal(self):
        marker = "PRIVATE-UNEXPECTED-RELEASE-FIELD"
        self.record["unexpected"] = {"nested": marker}
        self.capture()
        candidate_path = self.bundle / "candidate.json"
        candidate = json.loads(candidate_path.read_text())
        self.assertNotIn("unexpected", candidate["upstream"])
        self.assertNotIn(marker, candidate_path.read_text())
        candidate["upstream"]["unexpected"] = marker
        candidate_path.write_text(json.dumps(candidate))
        output = self.root / "proposal"
        command = ["python3", str(SCRIPT), "propose", "--candidate", str(candidate_path),
                   "--config", str(self.config), "--manifest", str(self.historical.manifest),
                   "--record", str(ROOT / "k8s/threat-bot/release-prod.json"), "--output-directory", str(output),
                   "--digest", self.digest]
        result = run_cli(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in output.iterdir():
            self.assertNotIn(marker, path.read_text())

    def test_capture_rejects_wrong_release_identity_or_mutated_oci_image(self):
        cases = [("version", "v0.2.0"), ("revision", "d" * 40),
                 ("repository", "CraftedSignal/ti-bot"), ("image_digest", "sha256:" + "e" * 64),
                 ("image", GHCR + ":latest"), ("platform", "linux/arm64"),
                 ("workflow", ".github/workflows/untrusted.yml")]
        for key, value in cases:
            with self.subTest(key=key):
                old = self.record[key]
                self.record[key] = value
                self.capture(success=False)
                self.record[key] = old
        for key in self.inspection["Labels"]:
            with self.subTest(label=key):
                old = self.inspection["Labels"][key]
                self.inspection["Labels"][key] = "unexpected"
                self.capture(success=False)
                self.inspection["Labels"][key] = old
        for key, value in (("Digest", "sha256:" + "e" * 64), ("Architecture", "arm64"), ("Os", "windows")):
            with self.subTest(inspection=key):
                old = self.inspection[key]
                self.inspection[key] = value
                self.capture(success=False)
                self.inspection[key] = old
        self.assertFalse(self.bundle.exists())

    def test_proposal_and_committed_pin_keep_exact_upstream_digest(self):
        self.capture()
        manifest = self.root / "deployment.yaml"
        manifest.write_bytes(self.historical.manifest.read_bytes())
        record = self.root / "release-prod.json"
        record.write_bytes((ROOT / "k8s/threat-bot/release-prod.json").read_bytes())
        output = self.root / "proposal"
        base = ["python3", str(SCRIPT)]
        args = ["propose", "--candidate", str(self.bundle / "candidate.json"),
                "--config", str(self.config), "--manifest", str(manifest), "--record", str(record),
                "--output-directory", str(output), "--digest", self.digest]
        result = run_cli(base + args, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        proposal = json.loads((output / "release-prod.json").read_text())
        self.assertEqual(proposal["image"], {"repository": AR, "digest": self.digest})
        pin = ["validate-pin", "--require-canonical", "--require-ghcr", "--config", str(self.config),
               "--manifest", str(output / "deployment.yaml"), "--record", str(output / "release-prod.json")]
        result = run_cli(base + pin, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("digest_image=" + AR + "@" + self.digest, result.stdout)
        proposal["image"]["digest"] = "sha256:" + "f" * 64
        (output / "release-prod.json").write_text(json.dumps(proposal))
        (output / "deployment.yaml").write_text((output / "deployment.yaml").read_text().replace(self.digest, "sha256:" + "f" * 64))
        result = run_cli(base + pin, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, "Even a matching manifest/record cannot substitute upstream bytes")

    def test_proposal_sets_missing_and_refreshes_old_pod_version_then_pin_rejects_tampering(self):
        self.capture()
        original = self.historical.manifest.read_text()
        original = re.sub(r"^        app\.kubernetes\.io/version:.*\n", "", original, flags=re.M)
        anchor = "      labels:\n        app.kubernetes.io/name: ti-bot\n"
        self.assertEqual(original.count(anchor), 1)
        manifest, record = self.root / "deployment.yaml", self.root / "release-prod.json"
        record.write_bytes((ROOT / "k8s/threat-bot/release-prod.json").read_bytes())
        for index, old in enumerate((None, "e" * 40)):
            with self.subTest(previous_pod_version=old):
                before = original if old is None else original.replace(anchor, anchor + '        app.kubernetes.io/version: "' + old + '"\n')
                manifest.write_text(before)
                output = self.root / ("label-proposal-" + str(index))
                result = run_cli(["python3", str(SCRIPT), "propose", "--candidate", str(self.bundle / "candidate.json"),
                                         "--config", str(self.config), "--manifest", str(manifest), "--record", str(record),
                                         "--output-directory", str(output), "--digest", self.digest], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                proposed = output / "deployment.yaml"
                correct = proposed.read_text()
                line = '        app.kubernetes.io/version: "' + self.revision + '"\n'
                self.assertEqual(correct.count(line), 1)
                self.assertEqual(manifest.read_text(), before, "Proposal must not edit its input manifest")
                check = ["python3", str(SCRIPT), "validate-pin", "--require-canonical", "--require-ghcr", "--config", str(self.config),
                         "--manifest", str(proposed), "--record", str(output / "release-prod.json")]
                self.assertEqual(run_cli(check, capture_output=True).returncode, 0)
                replacements = ("", line.replace(self.revision, "f" * 40), line + line, line.replace("        ", "      ", 1),
                                line + "        app.kubernetes.io/version: " + "f" * 40 + "\n",
                                line + "        app.kubernetes.io/version: '" + "f" * 40 + "'\n",
                                line + "        'app.kubernetes.io/version': " + "f" * 40 + "\n",
                                line + '        "app.kubernetes.io/version": "' + "f" * 40 + '"\n',
                                line + '        "app.kubernetes.io/vers\\u0069on": "' + "f" * 40 + '"\n',
                                line + "\n        app.kubernetes.io/version: " + "f" * 40 + "\n")
                damaged_manifests = [correct.replace(line, replacement) for replacement in replacements]
                # A Deployment metadata label cannot stand in for the pod label.
                damaged_manifests.append(correct.replace(line, "").replace("  labels:\n", '  labels:\n    app.kubernetes.io/version: "' + self.revision + '"\n', 1))
                for damage, damaged in zip(("missing", "wrong", "duplicate", "misindented", "unquoted-value-duplicate", "single-quoted-value-duplicate",
                                            "single-quoted-key-duplicate", "double-quoted-key-duplicate", "escaped-key-duplicate", "blank-separated-duplicate", "deployment-only"), damaged_manifests):
                    with self.subTest(tampered_label=damage):
                        proposed.write_text(damaged)
                        rejected = run_cli(check, capture_output=True, text=True)
                        self.assertNotEqual(rejected.returncode, 0)
                        self.assertNotIn("digest_image=", rejected.stdout)

    def test_same_image_configuration_change_changes_only_the_pod_configuration_checksum(self):
        manifest = self.historical.manifest
        manifests = []
        for index, config in enumerate(("reviewed config one\n", "reviewed config two\n")):
            self.config.write_text(config)
            self.bundle = self.root / ("candidate-" + str(index))
            self.capture()
            output = self.root / ("config-proposal-" + str(index))
            result = run_cli(["python3", str(SCRIPT), "propose", "--candidate", str(self.bundle / "candidate.json"),
                              "--config", str(self.config), "--manifest", str(manifest),
                              "--record", str(ROOT / "k8s/threat-bot/release-prod.json"),
                              "--output-directory", str(output), "--digest", self.digest], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = output / "deployment.yaml"
            text = manifest.read_text()
            checksum = hashlib.sha256(self.config.read_bytes()).hexdigest()
            self.assertIn('        threat-bot.craftedsignal.io/config-sha256: "' + checksum + '"\n', text)
            manifests.append(text)
        self.assertNotEqual(manifests[0].split("  template:\n", 1)[1], manifests[1].split("  template:\n", 1)[1],
                            "A configuration-only change must cause a Kubernetes rollout")
        strip_checksum = lambda text: re.sub(r"^        threat-bot\.craftedsignal\.io/config-sha256:.*\n", "", text, flags=re.M)
        self.assertEqual(strip_checksum(manifests[0]), strip_checksum(manifests[1]),
                         "Image/source and every other workload setting must stay identical")

    def test_canonical_pin_rejects_missing_wrong_duplicate_and_misplaced_configuration_checksum(self):
        self.capture()
        output = self.root / "configuration-checksum-proposal"
        result = run_cli(["python3", str(SCRIPT), "propose", "--candidate", str(self.bundle / "candidate.json"),
                          "--config", str(self.config), "--manifest", str(self.historical.manifest),
                          "--record", str(ROOT / "k8s/threat-bot/release-prod.json"),
                          "--output-directory", str(output), "--digest", self.digest], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = output / "deployment.yaml"
        correct = manifest.read_text()
        line = '        threat-bot.craftedsignal.io/config-sha256: "' + hashlib.sha256(self.config.read_bytes()).hexdigest() + '"\n'
        self.assertEqual(correct.count(line), 1)
        check = ["python3", str(SCRIPT), "validate-pin", "--require-canonical", "--require-ghcr",
                 "--config", str(self.config), "--manifest", str(manifest), "--record", str(output / "release-prod.json")]
        self.assertEqual(run_cli(check, capture_output=True).returncode, 0)
        damages = {
            "missing": correct.replace(line, ""),
            "wrong": correct.replace(line, line.replace(hashlib.sha256(self.config.read_bytes()).hexdigest(), "f" * 64)),
            "duplicate": correct.replace(line, line + line),
            "blank-separated-duplicate": correct.replace(line, line + "\n" + line),
            "quoted-key-duplicate": correct.replace(line, line + line.replace("config-sha256:", 'config-sha256":').replace("        threat-bot", '        "threat-bot')),
            "duplicate-annotation-map": correct.replace("      annotations:\n", "      annotations:\n      annotations:\n"),
            "wrong-scope": correct.replace(line, "").replace("  annotations:\n", "  annotations:\n" + line[4:], 1),
        }
        for name, damaged in damages.items():
            with self.subTest(damage=name):
                manifest.write_text(damaged)
                rejected = run_cli(check, capture_output=True, text=True)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertNotIn("digest_image=", rejected.stdout)

    def test_proposal_adds_missing_checksum_and_preserves_unrelated_pod_annotations(self):
        self.capture()
        original = self.historical.manifest.read_text()
        missing = re.sub(r"      annotations:\n        threat-bot\.craftedsignal\.io/config-sha256:[^\n]*\n", "", original)
        unrelated = original.replace("      annotations:\n", '      annotations:\n        example.invalid/note: "preserve"\n')
        for index, before in enumerate((missing, unrelated)):
            with self.subTest(previous_annotations=index):
                manifest = self.root / "deployment.yaml"
                manifest.write_text(before)
                output = self.root / ("annotation-proposal-" + str(index))
                result = run_cli(["python3", str(SCRIPT), "propose", "--candidate", str(self.bundle / "candidate.json"),
                                  "--config", str(self.config), "--manifest", str(manifest),
                                  "--record", str(ROOT / "k8s/threat-bot/release-prod.json"),
                                  "--output-directory", str(output), "--digest", self.digest], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                text = (output / "deployment.yaml").read_text()
                self.assertIn('        threat-bot.craftedsignal.io/config-sha256: "' + hashlib.sha256(self.config.read_bytes()).hexdigest() + '"\n', text)
                if index == 1:
                    self.assertIn('        example.invalid/note: "preserve"\n', text)
                self.assertEqual(manifest.read_text(), before)

    def test_sealed_metadata_rejects_tampering_before_cloud_authentication(self):
        self.capture()
        checksum = hashlib.sha256((self.bundle / "checksums.sha256").read_bytes()).hexdigest()
        args = ["python3", str(SCRIPT), "verify", "--bundle", str(self.bundle),
                "--checksums-sha256", checksum, "--source-sha", self.revision,
                "--infrastructure-sha", "c" * 40, "--image-id", self.digest]
        self.assertEqual(run_cli(args, capture_output=True).returncode, 0)
        (self.bundle / "candidate.json").write_text((self.bundle / "candidate.json").read_text() + " ")
        self.assertNotEqual(run_cli(args, capture_output=True).returncode, 0)

    def test_resolve_rejects_untrusted_references_before_oci_access(self):
        record = self.root / "release-record.json"
        record.write_text(json.dumps(self.record))
        args = ["python3", str(SCRIPT), "resolve-ghcr", "--release-record", str(record),
                "--version", "v0.1.0", "--source-sha", self.revision]
        result = run_cli(args, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ghcr_image=" + GHCR + "@" + self.digest, result.stdout)
        self.record["image"] = "attacker.example/payload:latest"
        record.write_text(json.dumps(self.record))
        result = run_cli(args, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_runner_output_file_is_not_used_by_cli_fixture(self):
        output = self.root / "runner-output"
        output.write_text("existing\n")
        record = self.root / "release-record.json"
        record.write_text(json.dumps(self.record))
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
            result = run_cli(["python3", str(SCRIPT), "resolve-ghcr", "--release-record", str(record),
                              "--version", "v0.1.0", "--source-sha", self.revision],
                             text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ghcr_image=" + GHCR + "@" + self.digest, result.stdout)
        self.assertEqual("existing\n", output.read_text())



class FloorReleaseEvolutionTest(unittest.TestCase):
    """Independent CLI obligations: two owned images and exact reviewed binding/config bytes."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = "a" * 40
        self.digest = "sha256:" + "b" * 64
        self.target = AR + "@" + self.digest
        self.record = dict(schema_version=2, repository="CraftedSignal/threat-bot", version="v0.14.47",
                           revision=self.source, image=GHCR + "@" + self.digest, image_digest=self.digest,
                           platform="linux/amd64", workflow=".github/workflows/release.yml",
                           reader_protocols=["manual-editorial-publication-v1"])
        self.binding = dict(contract="manual-editorial-floor-instance-v1", expected_image=self.target,
                            pvc_name="ti-bot-data", pvc_uid="22222222-2222-4222-8222-222222222222",
                            database_path="/app/data/data.db")
        self.config = self.root / "configmap.yaml"
        self.upstream = self.root / "release-record.json"
        self.inspection = self.root / "inspection.json"
        self.bundle = self.root / "candidate"
        self.manifest = self.root / "deployment.yaml"
        self.historical = historical_pair(self.root / "historical", ROOT)
        self.single = self.historical.manifest.read_text()
        old_image = json.loads((ROOT / "k8s/threat-bot/release-prod.json").read_text())["image"]
        self.init = ("      initContainers:\n        - name: publication-reader-floor\n          image: " +
                     old_image["repository"] + "@" + old_image["digest"] + "\n")
        self.dual = self.single.replace("      containers:\n", self.init + "      containers:\n", 1)
        self.manifest.write_text(self.dual)
        self.calls = []
        self.addCleanup(self.artifacts)
        self.config.write_bytes(self.config_bytes())

    def config_bytes(self, binding=None, style="|", tail="\n"):
        raw = json.dumps(self.binding if binding is None else binding, sort_keys=True)
        return ("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ti-bot-config\n  namespace: ti-bot\n"
                "data:\n  config.yaml: |\n    reviewed: true\n  manual-publication-floor.json: " + style +
                "\n    " + raw + tail).encode()

    def artifacts(self):
        destination = os.environ.get("THREAT_BOT_EVOLUTION_ARTIFACTS")
        if destination:
            output = Path(destination) / self._testMethodName
            output.mkdir(parents=True, exist_ok=True)
            (output / "cli-transcript.json").write_text(json.dumps(self.calls, indent=2) + "\n")
            for path in self.root.rglob("*"):
                if path.is_file() and path.suffix in (".json", ".yaml"):
                    target = output / path.relative_to(self.root)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())

    def cli(self, *args, success=True, hosted_output=None):
        argv = ["python3", str(SCRIPT), *map(str, args)]
        environment = os.environ.copy()
        environment.pop("GITHUB_OUTPUT", None)
        if hosted_output is not None:
            environment["GITHUB_OUTPUT"] = str(hosted_output)
        result = subprocess.run(argv, env=environment, capture_output=True, text=True, timeout=15)
        self.calls.append(dict(argv=argv, exit=result.returncode, stdout=result.stdout, stderr=result.stderr))
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def stage(self, success=True, optional=False):
        self.upstream.write_text(json.dumps(self.record))
        return self.cli("check-reader-floor-binding", "--release-record", self.upstream,
                        "--version", "v0.14.47", "--source-sha", self.source, "--config", self.config,
                        *(["--if-present"] if optional else []), success=success)

    def capture(self, success=True):
        self.upstream.write_text(json.dumps(self.record))
        self.inspection.write_text(json.dumps(dict(Digest=self.digest, Architecture="amd64", Os="linux",
            Labels={"org.opencontainers.image.source": "https://github.com/CraftedSignal/threat-bot",
                    "org.opencontainers.image.revision": self.source,
                    "org.opencontainers.image.version": "v0.14.47"})))
        return self.cli("capture-ghcr", "--release-record", self.upstream, "--inspection", self.inspection,
                        "--version", "v0.14.47", "--source-sha", self.source, "--config", self.config,
                        "--bundle", self.bundle, "--infrastructure-sha", "c" * 40, "--run-id", "123",
                        "--configuration-revision", "d" * 40, success=success)

    def propose(self, name="proposal", success=True):
        output = self.root / name
        self.cli("propose", "--candidate", self.bundle / "candidate.json", "--config", self.config,
                 "--current-config", self.historical.config, "--manifest", self.manifest,
                 "--record", ROOT / "k8s/threat-bot/release-prod.json", "--digest", self.digest,
                 "--output-directory", output, success=success)
        if not success:
            self.assertFalse(output.exists())
        return output

    def pin(self, output, success=True, strict=False, hosted_output=None):
        return self.cli("validate-pin", "--require-canonical", "--require-ghcr", "--manifest", output / "deployment.yaml",
                        "--record", output / "release-prod.json", "--config", output / "configmap.yaml",
                        *(["--require-reader-floor-layout"] if strict else []), success=success, hosted_output=hosted_output)

    def test_floor_release_two_owned_images_advance_with_exact_configuration(self):
        self.stage()
        self.capture()
        checksum = hashlib.sha256((self.bundle / "checksums.sha256").read_bytes()).hexdigest()
        self.cli("verify", "--bundle", self.bundle, "--source-sha", self.source,
                 "--infrastructure-sha", "c" * 40, "--image-id", self.digest, "--checksums-sha256", checksum)
        for index, manifest in enumerate((self.dual, self.single.replace("      nodeSelector:\n", self.init + "      nodeSelector:\n", 1))):
            self.manifest.write_text(manifest)
            output = self.propose("proposal-" + str(index))
            self.assertEqual((output / "configmap.yaml").read_bytes(), self.config.read_bytes())
            parsed = json.loads(subprocess.check_output(["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))", str(output / "deployment.yaml")]))
            pod = parsed["spec"]["template"]["spec"]
            self.assertEqual([(x["name"], x["image"]) for x in pod["containers"]], [("ti-bot", self.target)])
            self.assertEqual([(x["name"], x["image"]) for x in pod["initContainers"]], [("publication-reader-floor", self.target)])
            proposed = json.loads((output / "release-prod.json").read_text())
            self.assertEqual(proposed["upstream"], self.record)
            self.assertEqual(proposed["configuration"]["revision"], "d" * 40)
            self.assertEqual(parsed["metadata"]["annotations"]["threat-bot.craftedsignal.io/source-revision"], self.source)
            self.assertEqual(parsed["spec"]["template"]["metadata"]["annotations"]["threat-bot.craftedsignal.io/config-sha256"], hashlib.sha256(self.config.read_bytes()).hexdigest())
            self.assertEqual(self.pin(output).stdout, "image_digest=" + self.digest + "\ndigest_image=" + self.target + "\n")
            self.pin(output, strict=True)
            runner_output = self.root / ("runner-output-" + str(index))
            prefix = "existing=preserved\n"
            runner_output.write_text(prefix)
            expected = "image_digest=" + self.digest + "\ndigest_image=" + self.target + "\n"
            self.assertEqual(self.pin(output, strict=True, hosted_output=runner_output).stdout, "")
            self.assertEqual(runner_output.read_text(), prefix + expected)
            path = output / "deployment.yaml"
            path.write_text(path.read_text().replace(self.target, AR + "@sha256:" + "e" * 64, 1))
            self.pin(output, success=False)
            self.assertEqual(self.pin(output, success=False, strict=True, hosted_output=runner_output).stdout, "")
            self.assertEqual(runner_output.read_text(), prefix + expected)

    def test_floor_release_optional_historical_import_and_transitional_binding(self):
        self.config.write_text("apiVersion: v1\nkind: ConfigMap\ndata:\n  config.yaml: |\n    reviewed: true\n")
        self.record.pop("reader_protocols")
        self.record["schema_version"] = 1
        self.stage(optional=True)
        self.stage(success=False)
        self.capture()
        self.manifest.write_text(self.single)
        output = self.propose()
        self.pin(output)
        result = self.pin(output, strict=True, success=False)
        self.assertNotIn("unrecognized arguments", result.stderr)
        self.record.update(schema_version=2, reader_protocols=["manual-editorial-publication-v1"])
        self.config.write_bytes(self.config_bytes())
        self.bundle = self.root / "transitional-candidate"
        self.stage()
        self.capture()
        output = self.propose("transitional")
        self.pin(output)
        self.pin(output, strict=True, success=False)

    def test_floor_release_stale_or_malformed_binding_refuses_before_capture(self):
        cases = [dict(self.binding, expected_image=AR + "@sha256:" + "c" * 64),
                 dict(self.binding, database_path="/wrong.db"), dict(self.binding, pvc_uid="00000000-0000-0000-0000-000000000000"),
                 dict(self.binding, extra=True), dict(self.binding, pvc_name=True)]
        for index, binding in enumerate(cases):
            with self.subTest(binding=binding):
                self.config.write_bytes(self.config_bytes(binding))
                result = self.stage(success=False, optional=True)
                if index == 0:
                    self.assertIn("configuration_revision", result.stderr)
                self.capture(success=False)
                self.assertFalse(self.bundle.exists())
        self.config.write_bytes(self.config_bytes().replace(b'"contract":', b'"contract": "manual-editorial-floor-instance-v1", "contract":', 1))
        self.stage(success=False)
        self.capture(success=False)
        self.assertFalse(self.bundle.exists())

    def test_floor_release_init_never_accepts_schema_one_claims_or_missing_binding(self):
        self.record["schema_version"] = 1
        self.stage(success=False)
        self.capture(success=False)
        self.config.write_text("reviewed historical configuration\n")
        self.capture()
        self.propose(success=False)

    def test_floor_release_rejects_ambiguous_or_unowned_images(self):
        self.capture()
        image_line = next(line for line in self.init.splitlines(keepends=True) if "image:" in line)
        cases = [self.dual.replace("name: publication-reader-floor", "name: other-reader", 1),
                 self.dual.replace(image_line, image_line + image_line, 1),
                 self.dual.replace(image_line, image_line.replace("@sha256:", ":latest # @sha256:"), 1),
                 self.dual.replace("      containers:\n", self.init + "      containers:\n", 1),
                 self.dual.replace("      nodeSelector:\n", "        - name: extra\n" + image_line + "      nodeSelector:\n", 1),
                 self.dual.replace("metadata:\n", "metadata: &hidden\n", 1),
                 self.dual.replace("metadata:\n", "metadata: !unsafe\n", 1),
                 self.dual + "---\nkind: Deployment\n",
                 self.dual.replace("  replicas: 1\n", "  replicas: 1\n  replicas: 1\n", 1)]
        for index, manifest in enumerate(cases):
            with self.subTest(case=index):
                self.manifest.write_text(manifest)
                self.propose("refused-" + str(index), success=False)

    def test_floor_release_yaml_renderer_and_outer_bytes_remain_exact(self):
        for index, (style, tail) in enumerate((("|", "\n"), ("|-", "\n"), ("|+", "\n\n"))):
            for ending in ("lf", "crlf", "no-final-newline"):
                raw = self.config_bytes(style=style, tail=tail)
                if ending == "crlf": raw = raw.replace(b"\n", b"\r\n")
                if ending == "no-final-newline": raw = raw.rstrip(b"\n")
                self.config.write_bytes(raw)
                expected = json.loads(subprocess.check_output(["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.binread(ARGV[0]))['data']['manual-publication-floor.json'])", str(self.config)]))
                self.assertEqual(json.loads(expected), self.binding)
                self.stage()
                self.bundle = self.root / ("literal-" + str(index) + "-" + ending)
                self.capture()
                output = self.propose("literal-proposal-" + str(index) + "-" + ending)
                self.assertEqual((output / "configmap.yaml").read_bytes(), raw)
                actual = json.loads(subprocess.check_output(["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.binread(ARGV[0]))['data']['manual-publication-floor.json'])", str(output / "configmap.yaml")]))
                self.assertEqual(actual, expected)
                self.pin(output, strict=True)

class HistoricalFixtureBoundaryTest(unittest.TestCase):
    def test_historical_pair_does_not_inherit_source_floor_layout_or_binding(self):
        from threat_bot_test_fixture import historical_pair
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            folder = source / "k8s/threat-bot"
            folder.mkdir(parents=True)
            (folder / "release-prod.json").write_bytes((ROOT / "k8s/threat-bot/release-prod.json").read_bytes())
            (folder / "deployment.yaml").write_text("initContainers: [unrelated-source-floor]\n")
            (folder / "configmap.yaml").write_text("data:\n  manual-publication-floor.json: unrelated-source-binding\n")
            fixture = historical_pair(root / "historical", source)
            parsed = json.loads(subprocess.check_output(["ruby", "-ryaml", "-rjson", "-e",
                "puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))", str(fixture.manifest)]))
            pod = parsed["spec"]["template"]["spec"]
            self.assertNotIn("initContainers", pod)
            self.assertEqual([item["name"] for item in pod["containers"]], ["ti-bot"])
            record = json.loads((folder / "release-prod.json").read_text())
            self.assertEqual(pod["containers"][0]["image"], record["image"]["repository"] + "@" + record["image"]["digest"])
            self.assertNotIn(b"manual-publication-floor.json", fixture.config.read_bytes())
            self.assertNotIn("unrelated-source", fixture.manifest.read_text())

    def test_explicit_floor_factory_has_exactly_one_init(self):
        fixture = FloorReleaseEvolutionTest()
        fixture.setUp()
        try:
            self.assertNotIn("      initContainers:\n", fixture.single)
            self.assertEqual(fixture.dual.count("      initContainers:\n"), 1)
            self.assertEqual(fixture.dual.count("- name: publication-reader-floor\n"), 1)
        finally:
            fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()
