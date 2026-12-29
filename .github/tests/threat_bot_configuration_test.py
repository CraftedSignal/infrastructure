"""Only a fixed configuration blob may cross from a reviewed branch into trusted validation."""
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
from threat_bot_test_fixture import historical_pair

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_configuration", ROOT / ".github/scripts/threat-bot-release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ConfigurationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name) / "configmap.yaml"
        self.revision = "d" * 40
        self.raw = b"apiVersion: v1\nkind: ConfigMap\ndata:\n  config.yaml: |\n    pipeline:\n      auto_publish: false\n"
        self.payload = {"type": "file", "path": "k8s/threat-bot/configmap.yaml", "encoding": "base64",
                        "size": len(self.raw), "content": base64.b64encode(self.raw).decode(),
                        "sha": hashlib.sha1(b"blob " + str(len(self.raw)).encode() + b"\0" + self.raw).hexdigest()}
        self.calls = []
        self.environment = mock.patch.dict(os.environ, {}, clear=False)
        self.environment.start()
        os.environ.pop("GITHUB_OUTPUT", None)
        self.addCleanup(self.environment.stop)

    def args(self, revision):
        return SimpleNamespace(configuration_revision=revision, infrastructure_sha="c" * 40, output=self.output)

    def run_remote(self, command, **kwargs):
        self.calls.append(command)
        if command[0] == "git":
            return (self.revision + "\trefs/heads/reviewed-configuration\n").encode()
        return json.dumps(self.payload).encode()

    def test_default_reads_the_canonical_file_without_fetch_or_candidate_checkout(self):
        release.stage_configuration(self.args(""), run=self.run_remote)
        self.assertEqual(self.output.read_bytes(), (ROOT / "k8s/threat-bot/configmap.yaml").read_bytes())
        self.assertEqual(self.calls, [])

    def test_override_reads_only_the_fixed_blob_at_a_same_repository_branch_head(self):
        release.stage_configuration(self.args(self.revision), run=self.run_remote)
        self.assertEqual(self.output.read_bytes(), self.raw)
        self.assertEqual(self.calls[0], ["git", "ls-remote", "--heads", "--refs", "https://github.com/CraftedSignal/infrastructure.git"])
        self.assertEqual(self.calls[1], ["gh", "api", "--hostname", "github.com", "--method", "GET",
                         "repos/CraftedSignal/infrastructure/contents/k8s/threat-bot/configmap.yaml", "-f", "ref=" + self.revision])
        self.assertFalse(any("checkout" in command or "archive" in command for command in self.calls))

    def test_invalid_or_foreign_revision_and_foreign_paths_fail_closed(self):
        for revision in ("main", "d" * 39, "D" * 40, "other/repo@" + self.revision, "../main", "d" * 40 + ";id"):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                release.stage_configuration(self.args(revision), run=self.run_remote)
        self.assertEqual(self.calls, [])
        with self.assertRaises(ValueError):
            release.stage_configuration(self.args("e" * 40), run=self.run_remote)
        self.assertEqual(len(self.calls), 1)
        self.calls.clear()
        self.payload["path"] = ".github/workflows/untrusted.yml"
        with self.assertRaises(ValueError):
            release.stage_configuration(self.args(self.revision), run=self.run_remote)
        self.assertFalse(self.output.exists())

    def test_changed_bytes_wrong_size_non_file_or_oversized_configuration_is_rejected(self):
        for key, value in (("sha", "e" * 40), ("size", len(self.raw) + 1), ("size", 65537),
                           ("encoding", "none"), ("type", "symlink"), ("content", "invalid!")):
            old = self.payload[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.payload[key] = value
                release.stage_configuration(self.args(self.revision), run=self.run_remote)
            self.payload[key] = old
            self.assertFalse(self.output.exists())


    def test_floor_release_exact_git_config_bytes_survive_cli_capture_propose_and_pin(self):
        root = Path(self.tmp.name)
        historical = historical_pair(root / "historical", ROOT)
        script = ROOT / ".github/scripts/threat-bot-release.py"
        published = json.loads((ROOT / "k8s/threat-bot/release-prod.json").read_text())
        upstream = root / "upstream.json"
        upstream.write_text(json.dumps(published["upstream"]))
        inspection = root / "inspection.json"
        inspection.write_text(json.dumps(dict(Digest=published["image"]["digest"], Architecture="amd64", Os="linux",
            Labels={"org.opencontainers.image.source": "https://github.com/CraftedSignal/threat-bot",
                    "org.opencontainers.image.revision": published["source"]["sha"],
                    "org.opencontainers.image.version": published["upstream"]["version"]})))
        environment = os.environ.copy()
        environment.pop("GITHUB_OUTPUT", None)
        def cli(*args):
            result = subprocess.run(["python3", str(script), *map(str, args)], capture_output=True, text=True, env=environment)
            self.assertEqual(result.returncode, 0, result.stderr)
        for index, raw in enumerate((self.raw, self.raw.replace(b"\n", b"\r\n"), self.raw.rstrip(b"\n"))):
            config = root / ("exact-" + str(index) + ".yaml")
            config.write_bytes(raw)
            bundle, output = root / ("candidate-" + str(index)), root / ("proposal-" + str(index))
            cli("capture-ghcr", "--release-record", upstream, "--inspection", inspection,
                "--version", published["upstream"]["version"], "--source-sha", published["source"]["sha"],
                "--config", config, "--bundle", bundle, "--infrastructure-sha", "c" * 40,
                "--configuration-revision", "d" * 40, "--run-id", "123")
            cli("propose", "--candidate", bundle / "candidate.json", "--config", config,
                "--current-config", historical.config, "--manifest", historical.manifest,
                "--record", ROOT / "k8s/threat-bot/release-prod.json", "--digest", published["image"]["digest"], "--output-directory", output)
            self.assertEqual((output / "configmap.yaml").read_bytes(), raw)
            self.assertEqual(json.loads((output / "release-prod.json").read_text())["config_sha256"], hashlib.sha256(raw).hexdigest())
            cli("validate-pin", "--require-canonical", "--require-ghcr", "--manifest", output / "deployment.yaml",
                "--record", output / "release-prod.json", "--config", output / "configmap.yaml")


if __name__ == "__main__":
    unittest.main()
