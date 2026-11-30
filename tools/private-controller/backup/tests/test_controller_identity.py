import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

GUARD = Path(__file__).resolve().parents[1] / 'verify_controller.py'

class ControllerIdentityTest(unittest.TestCase):
    def verify(self, event, **overrides):
        with tempfile.TemporaryDirectory() as directory:
            event_file = Path(directory) / 'event.json'
            event_file.write_text(json.dumps(event))
            env = dict(os.environ, GITHUB_EVENT_PATH=str(event_file),
                       GITHUB_REPOSITORY_ID='12345', GITHUB_REPOSITORY_OWNER_ID='67890',
                       GITHUB_REF='refs/heads/main', GITHUB_EVENT_NAME='schedule',
                       GITHUB_SHA='a' * 40, GITHUB_WORKFLOW_SHA='a' * 40,
                       GITHUB_REPOSITORY='example/private-controller',
                       GITHUB_WORKFLOW_REF='example/private-controller/.github/workflows/cloudsql-backup-check.yml@refs/heads/main')
            env.update(overrides)
            return subprocess.run([sys.executable, str(GUARD), '12345', '67890'], env=env,
                                  text=True, capture_output=True)

    def test_valid_private_main_schedule(self):
        self.assertEqual(0, self.verify({'repository': {'id': 12345, 'private': True, 'full_name': 'example/private-controller',
                                                        'owner': {'id': 67890}}}).returncode)

    def test_rejects_public_wrong_repository_and_owner(self):
        for repo in ({'id': 12345, 'private': False, 'full_name': 'example/private-controller', 'owner': {'id': 67890}},
                     {'id': 999, 'private': True, 'full_name': 'example/private-controller', 'owner': {'id': 67890}},
                     {'id': 12345, 'private': True, 'full_name': 'example/private-controller', 'owner': {'id': 999}}):
            with self.subTest(repo=repo):
                self.assertNotEqual(0, self.verify({'repository': repo}).returncode)

    def test_rejects_wrong_ref_event_or_sha_and_context_id(self):
        event = {'repository': {'id': 12345, 'private': True, 'full_name': 'example/private-controller', 'owner': {'id': 67890}}}
        for override in ({'GITHUB_REF': 'refs/heads/branch'}, {'GITHUB_EVENT_NAME': 'push'},
                         {'GITHUB_SHA': 'main'}, {'GITHUB_WORKFLOW_SHA': 'b' * 40},
                         {'GITHUB_WORKFLOW_REF': 'example/private-controller/.github/workflows/other.yml@refs/heads/main'},
                         {'GITHUB_REPOSITORY_ID': '999'},
                         {'GITHUB_REPOSITORY_OWNER_ID': '999'}):
            with self.subTest(override=override):
                self.assertNotEqual(0, self.verify(event, **override).returncode)

    def test_missing_event_fields_fail_closed(self):
        self.assertNotEqual(0, self.verify({}).returncode)

if __name__ == '__main__':
    unittest.main()
