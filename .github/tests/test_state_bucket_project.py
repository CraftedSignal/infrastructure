import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / ".github/scripts/check-state-bucket-project.py"


class StateBucketProjectTest(unittest.TestCase):
    def run_checker(self, bucket, expected_project_number="589210153874"):
        return subprocess.run(
            [sys.executable, str(CHECKER), expected_project_number],
            input=json.dumps(bucket),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_accepts_bucket_in_expected_project(self):
        result = self.run_checker({"projectNumber": "589210153874"})
        self.assertEqual(0, result.returncode, result.stderr)

    def test_rejects_bucket_in_different_project(self):
        result = self.run_checker({"projectNumber": "671785339580"})
        self.assertNotEqual(0, result.returncode)
        self.assertIn("not owned by the project", result.stderr)

    def test_rejects_missing_project_metadata(self):
        result = self.run_checker({"name": "craftedsignal-tfstate-prod-589210153874"})
        self.assertNotEqual(0, result.returncode)

    def test_rejects_invalid_expected_project_number(self):
        result = self.run_checker({"projectNumber": "589210153874"}, "prod")
        self.assertEqual(2, result.returncode)


if __name__ == "__main__":
    unittest.main()