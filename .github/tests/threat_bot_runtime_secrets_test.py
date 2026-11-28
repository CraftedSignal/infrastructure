"""Read-only operator secret preflight must fail before a destructive Recreate rollout."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'tools/threat-bot-release/check_runtime_secrets.py'
PRIVATE = 'PRIVATE_SECRET_VALUE_NEVER_PRINT'


class RuntimeSecretsPreflightTest(unittest.TestCase):
    def deployment(self):
        return json.loads(subprocess.check_output([
            'ruby', '-ryaml', '-rjson', '-e', 'puts JSON.generate(YAML.safe_load(File.read(ARGV.fetch(0))))',
            str(ROOT / 'k8s/threat-bot/deployment.yaml')], text=True))

    def test_notifier_dispatch_token_is_a_required_runtime_reference(self):
        container = self.deployment()['spec']['template']['spec']['containers'][0]
        env = next(item for item in container['env'] if item['name'] == 'NOTIFIER_DISPATCH_TOKEN')
        self.assertFalse(env['valueFrom']['secretKeyRef'].get('optional', False))
        optional = next(item for item in container['env'] if item['name'] == 'ABUSECH_AUTH_KEY')
        self.assertTrue(optional['valueFrom']['secretKeyRef']['optional'])

    def run_check(self, mode='complete'):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'deployment.json'
            fixture = self.deployment()
            # Production must require notifier token; optional references stay optional.
            refs = fixture['spec']['template']['spec']['containers'][0]['env']
            next(item for item in refs if item['name'] == 'NOTIFIER_DISPATCH_TOKEN')['valueFrom']['secretKeyRef'].pop('optional', None)
            fixture['spec']['template']['spec']['initContainers'] = [{
                'name': 'init-fixture', 'env': [{'name': 'INIT_KEY', 'valueFrom': {'secretKeyRef': {
                    'name': 'init-secrets', 'key': 'required-init'}}}]}]
            manifest.write_text(json.dumps(fixture))
            executable = root / 'kubectl'
            executable.write_text('''#!/usr/bin/env python3
import json, os, sys
with open(os.environ['CALLS'], 'a') as stream:
    stream.write(json.dumps(sys.argv[1:]) + '\\n')
mode = os.environ['MODE']
if mode == 'denied':
    print(os.environ['PRIVATE'])
    print(os.environ['PRIVATE'], file=sys.stderr)
    sys.exit(1)
if mode == 'unexpected':
    print(os.environ['PRIVATE'])
elif not (mode == 'missing' and 'notifier-dispatch-token' in ' '.join(sys.argv)):
    print('present', end='')
''')
            executable.chmod(0o755)
            calls = root / 'calls.jsonl'
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'],
                       CALLS=str(calls), MODE=mode, PRIVATE=PRIVATE)
            result = subprocess.run(['python3', '-I', '-B', str(HELPER), '--manifest', str(manifest),
                                     '--context', 'fixture-context'], env=env, capture_output=True, text=True)
            observed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
            return result, observed

    def test_empty_context_fails_before_any_manifest_or_secret_subprocess(self):
        for context in ('', '   ', '\t\n'):
            with self.subTest(context=context), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                calls = root / 'calls'
                for name in ('ruby', 'kubectl'):
                    executable = root / name
                    executable.write_text('#!/bin/sh\nprintf called >> "$CALLS"\nexit 99\n')
                    executable.chmod(0o755)
                env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'], CALLS=str(calls))
                result = subprocess.run(['python3', '-I', '-B', str(HELPER), '--context', context],
                                        env=env, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(calls.exists(), 'Empty context must not invoke Ruby or kubectl')
                self.assertIn('nonempty explicit Kubernetes context', result.stderr)

    def test_all_required_keys_pass_without_querying_optional_refs_or_printing_values(self):
        result, calls = self.run_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('3 required runtime secret keys verified', result.stdout)
        self.assertEqual(len(calls), 3)
        for command in calls:
            self.assertIn('--context=fixture-context', command)
            self.assertIn('--namespace=ti-bot', command)
            self.assertEqual(command[2:4], ['get', 'secret'])
            self.assertNotIn(PRIVATE, ' '.join(command))
            self.assertNotIn('abusech-auth-key', ' '.join(command))
            self.assertNotIn('ti-bot-github-token', command)
            self.assertTrue(command[-1].startswith('-o=go-template='))
            self.assertIn('present', command[-1])
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        self.assertNotIn('present', result.stdout)

    def test_missing_notifier_fails_before_rollout_with_no_secret_values(self):
        result, calls = self.run_check('missing')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('NOTIFIER_DISPATCH_TOKEN', result.stderr)
        self.assertIn('notifier-dispatch-token', result.stderr)
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        self.assertFalse(any('apply' in call for call in calls))

    def test_kubectl_errors_and_unexpected_output_are_never_echoed(self):
        for mode in ('denied', 'unexpected'):
            with self.subTest(mode=mode):
                result, _ = self.run_check(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(PRIVATE, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
