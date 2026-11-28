import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / ".github/scripts/check-cloudsql-backup-age.py"
NOW = "2026-11-26T12:00:00Z"


class CloudSqlBackupAgeTest(unittest.TestCase):
    def run_checker(self, backups):
        result = subprocess.run(
            [sys.executable, str(CHECKER), "--max-age-hours", "36", "--now", NOW],
            input=json.dumps(backups),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def test_uses_latest_successful_automated_backup(self):
        result = self.run_checker(
            [
                {
                    "type": "AUTOMATED",
                    "status": "SUCCESSFUL",
                    "endTime": "2026-11-25T02:00:00Z",
                },
                {
                    "type": "AUTOMATED",
                    "status": "SUCCESSFUL",
                    "endTime": "2026-11-26T01:00:00Z",
                },
            ]
        )
        self.assertEqual("healthy", result["status"])
        self.assertEqual(11 * 60 * 60, result["backup_age_seconds"])

    def test_manual_backup_does_not_hide_stale_automated_backup(self):
        result = self.run_checker(
            [
                {
                    "type": "ON_DEMAND",
                    "status": "SUCCESSFUL",
                    "endTime": "2026-11-26T11:00:00Z",
                },
                {
                    "type": "AUTOMATED",
                    "status": "SUCCESSFUL",
                    "endTime": "2026-11-24T11:00:00Z",
                },
            ]
        )
        self.assertEqual("stale", result["status"])
        self.assertEqual("successful_automated_backup_exceeds_age_limit", result["reason"])

    def test_missing_success_is_stale(self):
        result = self.run_checker(
            [{"type": "AUTOMATED", "status": "FAILED", "endTime": "2026-11-26T11:00:00Z"}]
        )
        self.assertEqual("stale", result["status"])
        self.assertEqual("no_successful_automated_backup", result["reason"])

    def test_malformed_response_fails_closed(self):
        result = subprocess.run(
            [sys.executable, str(CHECKER), "--now", NOW],
            input="not json",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("check_error", json.loads(result.stdout)["status"])

    def test_rejects_timestamp_far_in_future(self):
        result = self.run_checker(
            [
                {
                    "type": "AUTOMATED",
                    "status": "SUCCESSFUL",
                    "endTime": "2026-11-27T12:00:00Z",
                }
            ]
        )
        self.assertEqual("check_error", result["status"])


if __name__ == "__main__":
    unittest.main()