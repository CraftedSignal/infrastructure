import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[4]
RUNNER = Path(__file__).resolve().parents[1] / 'check_backup.sh'
CHECKER = ROOT / '.github/scripts/check-cloudsql-backup-age.py'

class BackupRunnerTest(unittest.TestCase):
    def run_check(self, backups, *, query_fail=False, logging_fail=False):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            (temp / 'gcloud').write_text('''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:3] == ['sql', 'backups', 'list']:
    if os.getenv('QUERY_FAIL') == '1': sys.exit(1)
    print(os.environ['BACKUPS'])
elif args[:3] == ['logging', 'write', 'cloudsql-backup-recency']:
    with open(os.environ['LOG_PATH'], 'w') as f:
        json.dump({'payload': json.loads(args[3]), 'args': args[4:]}, f)
    if os.getenv('LOG_FAIL') == '1': sys.exit(1)
else:
    sys.exit(4)
''')
            (temp / 'gcloud').chmod(0o755)
            env = dict(os.environ, PATH=f'{temp}:' + os.environ['PATH'], PROJECT_ID='prod-test',
                       CHECKER_PATH=str(CHECKER), RUNNER_TEMP=directory, LOG_PATH=str(temp / 'log.json'),
                       BACKUPS=json.dumps(backups), QUERY_FAIL=str(int(query_fail)), LOG_FAIL=str(int(logging_fail)))
            result = subprocess.run(['bash', str(RUNNER)], env=env, capture_output=True, text=True)
            log = json.loads((temp / 'log.json').read_text()) if (temp / 'log.json').exists() else None
            return result, log

    def test_healthy_backup_publishes_info_and_succeeds(self):
        now = datetime.now(timezone.utc).isoformat()
        result, log = self.run_check([{'type': 'AUTOMATED', 'status': 'SUCCESSFUL', 'endTime': now}])
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('healthy', log['payload']['status'])
        self.assertIn('--severity=INFO', log['args'])
        self.assertIn('--project=prod-test', log['args'])

    def test_stale_and_query_failure_publish_error_and_fail(self):
        for backups, failure, status in [([], False, 'stale'), ([], True, 'check_error')]:
            with self.subTest(status=status):
                result, log = self.run_check(backups, query_fail=failure)
                self.assertNotEqual(0, result.returncode)
                self.assertEqual(status, log['payload']['status'])
                self.assertIn('--severity=ERROR', log['args'])

    def test_failed_log_write_fails_even_if_backup_healthy(self):
        now = datetime.now(timezone.utc).isoformat()
        result, _ = self.run_check([{'type': 'AUTOMATED', 'status': 'SUCCESSFUL', 'endTime': now}], logging_fail=True)
        self.assertNotEqual(0, result.returncode)

if __name__ == '__main__':
    unittest.main()
