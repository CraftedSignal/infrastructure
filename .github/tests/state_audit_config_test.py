import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / ".github/scripts/check-state-audit-config.py"


class StateAuditConfigTest(unittest.TestCase):
    def run_checker(self, policy):
        return subprocess.run(
            [sys.executable, str(CHECKER)],
            input=json.dumps(policy),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_accepts_cloud_storage_data_read_and_write_without_exemptions(self):
        result = self.run_checker(
            {
                "auditConfigs": [
                    {
                        "service": "storage.googleapis.com",
                        "auditLogConfigs": [
                            {"logType": "DATA_READ"},
                            {"logType": "DATA_WRITE"},
                        ],
                    }
                ]
            }
        )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_rejects_missing_log_types_and_all_services_only(self):
        for audit_configs in (
            [],
            [
                {
                    "service": "storage.googleapis.com",
                    "auditLogConfigs": [{"logType": "DATA_READ"}],
                }
            ],
            [
                {
                    "service": "allServices",
                    "auditLogConfigs": [
                        {"logType": "DATA_READ"},
                        {"logType": "DATA_WRITE"},
                    ],
                }
            ],
        ):
            with self.subTest(audit_configs=audit_configs):
                result = self.run_checker({"auditConfigs": audit_configs})
                self.assertNotEqual(0, result.returncode)
                self.assertIn("without exemptions", result.stderr)

    def test_rejects_any_data_access_exemption(self):
        result = self.run_checker(
            {
                "auditConfigs": [
                    {
                        "service": "storage.googleapis.com",
                        "auditLogConfigs": [
                            {"logType": "DATA_READ", "exemptedMembers": ["user:operator@example.net"]},
                            {"logType": "DATA_WRITE"},
                        ],
                    }
                ]
            }
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("without exemptions", result.stderr)

    def test_rejects_exemptions_in_all_services_policy(self):
        result = self.run_checker(
            {
                "auditConfigs": [
                    {
                        "service": "storage.googleapis.com",
                        "auditLogConfigs": [
                            {"logType": "DATA_READ"},
                            {"logType": "DATA_WRITE"},
                        ],
                    },
                    {
                        "service": "allServices",
                        "auditLogConfigs": [
                            {"logType": "DATA_READ", "exemptedMembers": ["user:operator@example.net"]}
                        ],
                    },
                ]
            }
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("without exemptions", result.stderr)


if __name__ == "__main__":
    unittest.main()