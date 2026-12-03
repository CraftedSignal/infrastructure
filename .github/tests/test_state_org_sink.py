import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / ".github/scripts/check-state-org-sink.py"
PROJECT_ID = "craftedsignal-shared"
WRITER = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
FILTER = " ".join(
    [
        'resource.labels.bucket_name="craftedsignal-tfstate"',
        'resource.labels.bucket_name="craftedsignal-tfstate-shared-671785339580"',
        'resource.labels.bucket_name="craftedsignal-tfstate-prod-589210153874"',
        'log_id("cloudaudit.googleapis.com/data_access")',
        'protoPayload.methodName="storage.buckets.setIamPolicy"',
        'protoPayload.methodName="storage.setIamPermissions"',
        'protoPayload.serviceName="logging.googleapis.com"',
        'protoPayload.serviceName="monitoring.googleapis.com"',
        'protoPayload.serviceName="serviceusage.googleapis.com"',
    ]
)


class StateOrgSinkTest(unittest.TestCase):
    def run_checker(self, sink):
        return subprocess.run(
            [sys.executable, str(CHECKER), PROJECT_ID, WRITER],
            input=json.dumps(sink),
            capture_output=True,
            text=True,
            check=False,
        )

    def valid_sink(self):
        return {
            "name": "terraform-state-audit-org",
            "destination": f"logging.googleapis.com/projects/{PROJECT_ID}/locations/europe-west1/buckets/terraform-state-audit",
            "includeChildren": True,
            "writerIdentity": WRITER,
            "filter": FILTER,
        }

    def test_accepts_correctly_routed_child_organization_sink(self):
        result = self.run_checker(self.valid_sink())
        self.assertEqual(0, result.returncode, result.stderr)

    def test_rejects_disabled_excluding_or_intercepting_sink(self):
        for field, value in (("disabled", True), ("exclusions", [{"name": "exclude-all", "filter": "true"}]), ("interceptChildren", True)):
            with self.subTest(field=field):
                sink = self.valid_sink()
                sink[field] = value
                self.assertNotEqual(0, self.run_checker(sink).returncode)

    def test_rejects_sink_without_child_projects(self):
        sink = self.valid_sink()
        sink["includeChildren"] = False
        result = self.run_checker(sink)
        self.assertNotEqual(0, result.returncode)

    def test_rejects_wrong_destination_or_writer(self):
        for field, value in (
            ("destination", "logging.googleapis.com/projects/other/locations/europe-west1/buckets/terraform-state-audit"),
            ("writerIdentity", "serviceAccount:other@example.iam.gserviceaccount.com"),
        ):
            with self.subTest(field=field):
                sink = self.valid_sink()
                sink[field] = value
                result = self.run_checker(sink)
                self.assertNotEqual(0, result.returncode)

    def test_rejects_sink_missing_xml_api_iam_coverage(self):
        sink = self.valid_sink()
        sink["filter"] = FILTER.replace("storage.setIamPermissions", "other-method")
        self.assertNotEqual(0, self.run_checker(sink).returncode)

    def test_rejects_sink_missing_production_state_coverage(self):
        sink = self.valid_sink()
        sink["filter"] = FILTER.replace("craftedsignal-tfstate-prod-589210153874", "other-bucket")
        result = self.run_checker(sink)
        self.assertNotEqual(0, result.returncode)


if __name__ == "__main__":
    unittest.main()