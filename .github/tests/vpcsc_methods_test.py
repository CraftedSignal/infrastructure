"""Run the real selector guard against bounded Terraform inputs and API metadata.

Failure modes recorded before implementation: skipped referenced selectors;
cross-service reuse checked against the wrong API; missing, duplicate or dynamic
local values silently passing; nested/commented assignments mistaken for locals;
and loss of existing literal-map and explicit-selector support.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "scripts/check-vpcsc-methods.sh"


class VpcscMethodsTest(unittest.TestCase):
    def run_guard(self, source):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            fixture = path / "selectors.tf"
            fixture.write_text(source)
            # Only the external metadata boundary is replaced. Unexpected service
            # queries fail rather than returning an empty supportedMethods list.
            gcloud = path / "gcloud"
            gcloud.write_text('''#!/usr/bin/env python3
import json
import sys
expected = ["access-context-manager", "supported-services", "describe"]
if sys.argv[1:4] != expected or sys.argv[5:] != ["--format=json"]:
    sys.exit("unexpected metadata command")
methods = {
    "logging.googleapis.com": ["ConfigServiceV2.GetBucket", "ConfigServiceV2.GetSink"],
    "storage.googleapis.com": ["google.storage.objects.list"],
}
if sys.argv[4] not in methods:
    sys.exit("unexpected service")
print(json.dumps({"supportedMethods": [{"method": item} for item in methods[sys.argv[4]]]}))
''')
            gcloud.chmod(0o700)
            return subprocess.run(
                [str(GUARD), str(fixture)], text=True, capture_output=True,
                env={**os.environ, "PATH": str(path) + os.pathsep + os.environ["PATH"]},
                timeout=15,
            )

    def test_literal_local_is_checked_at_every_service_binding(self):
        result = self.run_guard('''
locals {
  logging_methods = ["ConfigServiceV2.GetBucket", "ConfigServiceV2.GetSink",]
}
locals {
  unused_bad = ["not-a-method"]
  nested = { logging_methods = ["also-not-a-method"] }
  services = {
    "logging.googleapis.com" = local.logging_methods # shared methods
    "logging.googleapis.com" = local.logging_methods // second binding
  }
}
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK (4 selectors)", result.stdout)

    def test_prefixed_method_in_shared_local_is_rejected_with_suggestion(self):
        result = self.run_guard('''
locals {
  methods = ["google.logging.v2.ConfigServiceV2.GetBucket"]
  services = { "logging.googleapis.com" = local.methods }
}
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('invalid selector "google.logging.v2.ConfigServiceV2.GetBucket"', result.stderr)
        self.assertIn('did you mean: "ConfigServiceV2.GetBucket"', result.stderr)

    def test_reused_local_is_validated_against_each_service(self):
        result = self.run_guard('''
locals {
  methods = ["ConfigServiceV2.GetBucket"]
  services = {
    "logging.googleapis.com" = local.methods
    "storage.googleapis.com" = local.methods
  }
}
''')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('storage.googleapis.com: invalid selector "ConfigServiceV2.GetBucket"', result.stderr)

    def test_unresolved_or_nonliteral_reference_fails_closed(self):
        definitions = [
            "",  # Missing definition.
            'methods = concat(["ConfigServiceV2.GetBucket"], var.extra)',
            'methods = ["ConfigServiceV2.GetBucket"]\nmethods = ["ConfigServiceV2.GetSink"]',
            'methods = ["ConfigServiceV2.GetBucket"] + var.extra',
            'methods = ["ConfigServiceV2.GetBucket", var.extra]',
        ]
        for definition in definitions:
            with self.subTest(definition=definition):
                result = self.run_guard('locals {\n' + definition + '''
services = { "logging.googleapis.com" = local.methods }
}
''')
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("local.methods", result.stderr)

    def test_existing_literal_and_explicit_selector_forms(self):
        result = self.run_guard('''
locals {
  services = { "logging.googleapis.com" = ["ConfigServiceV2.GetBucket", "ConfigServiceV2.GetSink"] }
}
operations {
  service_name = "storage.googleapis.com"
  method_selectors { permission = "google.storage.objects.list" }
}
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK (3 selectors)", result.stdout)


if __name__ == "__main__":
    unittest.main()
