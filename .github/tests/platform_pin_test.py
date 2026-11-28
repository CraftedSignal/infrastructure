import importlib.util
import unittest
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/platform-pin.py'

class PlatformPinTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('platform_pin', SCRIPT)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def pin(self):
        return {'schema_version': 1, 'version': '1.2.3', 'image': 'europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/app@sha256:' + 'a' * 64, 'source_repository': 'CraftedSignal/platform', 'source_sha': 'b' * 40}

    def test_production_uses_committed_digest_for_push_and_manual_recovery(self):
        for version in ['', '1.2.3', 'v1.2.3']:
            result = self.module.prepare('prod', version, self.pin())
            self.assertEqual(result['pinned_digest'], 'sha256:' + 'a' * 64)
            self.assertEqual(result['version'], '1.2.3')
            self.assertEqual(result['environment'], 'prod')

    def test_production_cannot_override_committed_version_or_mutable_tag(self):
        for version in ['1.2.4', 'latest', '1.2.3\nx=y']:
            with self.assertRaises(ValueError):
                self.module.prepare('prod', version, self.pin())
        for key, value in [('image', 'repo:latest'), ('source_sha', 'main'), ('source_repository', 'attacker/platform')]:
            pin = self.pin()
            pin[key] = value
            with self.assertRaises(ValueError):
                self.module.prepare('prod', '', pin)

    def test_retired_and_unknown_environments_cannot_prepare_a_deployment(self):
        for environment in ['demo', 'shared', 'staging', '', 'prod\noutput=x']:
            for version in ['', 'v1.2.3', 'sha-abcdef0']:
                with self.subTest(environment=environment, version=version):
                    with self.assertRaises(ValueError):
                        self.module.prepare(environment, version, self.pin())

    def test_default_cli_consumes_the_release_record_next_to_the_chart(self):
        root = SCRIPT.parents[2]
        path = root / 'k8s/charts/craftedsignal/release-prod.json'
        self.assertTrue(path.is_file(), 'release metadata belongs beside its application chart')
        pin = json.loads(path.read_text())
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'outputs'
            result = subprocess.run([sys.executable, str(SCRIPT), '--environment', 'prod'],
                                    cwd=root, env={**os.environ, 'GITHUB_OUTPUT': str(output)},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('pinned_digest=' + pin['image'].split('@')[1], output.read_text())
        self.assertFalse((root / 'deployments').exists())

if __name__ == '__main__':
    unittest.main()
