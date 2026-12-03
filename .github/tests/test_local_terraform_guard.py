import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "terraform-offline-check.sh"

class LocalTerraformGuardTest(unittest.TestCase):
    def test_runs_only_backend_disabled_with_isolated_credentials_and_data(self):
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            log = work / "calls.jsonl"
            fake = work / "terraform"
            fake.write_text("#!/usr/bin/env python3\nimport json, os, sys\nwith open(" + repr(str(log)) + ", 'a') as f: f.write(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ)})+'\\n')\n")
            fake.chmod(0o755)
            env = dict(os.environ, PATH=str(work) + os.pathsep + os.environ['PATH'], GOOGLE_APPLICATION_CREDENTIALS='/secret/key', GOOGLE_IMPERSONATE_SERVICE_ACCOUNT='test@example', TF_CLI_ARGS_init='-backend=true', TF_VAR_token='should-not-be-passed')
            result = subprocess.run([str(SCRIPT), 'prod'], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0]['argv'][1:], ['init', '-backend=false', '-input=false', '-lockfile=readonly'])
            self.assertEqual(calls[1]['argv'][1:], ['validate', '-no-color'])
            self.assertNotEqual(calls[0]['env']['HOME'], env.get('HOME'))
            self.assertEqual(calls[0]['env']['TF_DATA_DIR'], calls[1]['env']['TF_DATA_DIR'])
            for call in calls:
                for name in ('GOOGLE_APPLICATION_CREDENTIALS', 'GOOGLE_IMPERSONATE_SERVICE_ACCOUNT', 'TF_CLI_ARGS_init', 'TF_VAR_token'):
                    self.assertNotIn(name, call['env'])
            self.assertFalse(Path(calls[0]['env']['TF_DATA_DIR']).exists())

    def test_rejects_live_commands_and_additional_arguments(self):
        for args in ([], ['prod', 'plan'], ['prod', '-backend=true'], ['demo'], ['../prod']):
            result = subprocess.run([str(SCRIPT), *args], text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0, args)

if __name__ == '__main__':
    unittest.main()
