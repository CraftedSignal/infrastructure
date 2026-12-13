import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "classify-terraform-plan.py"
ROOT = SCRIPT.parents[2]


def diagnostic(summary, detail="", severity="error", **metadata):
    return json.dumps({"type": "diagnostic", "diagnostic": {"severity": severity, "summary": summary, "detail": detail, **metadata}})


class TerraformPlanDiagnosticsTest(unittest.TestCase):
    def run_classifier(self, lines, stderr="", exit_code=1):
        with tempfile.TemporaryDirectory() as tmp:
            stdout_file = Path(tmp) / "terraform.jsonl"
            stderr_file = Path(tmp) / "terraform.stderr"
            stdout_file.write_text(lines, encoding="utf-8")
            stderr_file.write_text(stderr, encoding="utf-8")
            return subprocess.run([sys.executable, str(SCRIPT), "--json-log", str(stdout_file), "--stderr-log", str(stderr_file), "--exit-code", str(exit_code)], text=True, capture_output=True)

    def test_only_allowlisted_error_information_is_emitted(self):
        secret = "leak-me-PRIVATE-CONTENT"
        error = diagnostic("Error reading secret", f"googleapi: Error 403: Permission 'secretmanager.secrets.get' denied for {secret}; project={secret}; Permission 'malicious.private.secret' denied")
        plan = json.dumps({"type": "planned_change", "change": {"timeout": secret}})
        warning = diagnostic("warning " + secret, "Permission 'secretmanager.secrets.get' denied", "warning")
        result = self.run_classifier("\n".join([plan, warning, error]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertNotIn("malicious.private.secret", result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["diagnostic_errors"], 1)
        self.assertEqual(report["diagnostic_categories"], {"permission_denied": 1})
        self.assertEqual(report["allowlisted_permissions"], ["secretmanager.secrets.get"])
        self.assertEqual(report["unclassified_errors"], 0)

    def test_timeout_requires_failure_phrase_not_attribute_name(self):
        result = self.run_classifier("\n".join([diagnostic("resource timeout value was invalid"), diagnostic("provider request failed", "context deadline exceeded")]))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_categories"], {"timeout": 1})
        self.assertEqual(report["unclassified_errors"], 1)

    def test_known_classes_count_diagnostics_not_matches(self):
        records = [
            diagnostic("googleapi: Error 403", "PERMISSION_DENIED: duplicate 403"),
            diagnostic("googleapi: Error 401", "UNAUTHENTICATED"),
            diagnostic("googleapi: Error 404"),
            diagnostic("googleapi: Error 400"),
            diagnostic("googleapi: Error 429", "RESOURCE_EXHAUSTED"),
            diagnostic("VPC_SERVICE_CONTROLS", "service perimeter denied"),
            diagnostic("Error acquiring the state lock"),
        ]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_errors"], 7)
        self.assertEqual(report["diagnostic_categories"], {
            "permission_denied": 1, "authentication": 1, "not_found": 1,
            "invalid_argument": 1, "rate_limit": 1, "service_perimeter": 1,
            "state_lock": 1,
        })
        self.assertEqual(report["unclassified_errors"], 0)

    def test_grpc_status_words_are_recognized(self):
        records = [diagnostic("rpc error: code = " + code) for code in
                   ("PermissionDenied", "NotFound", "InvalidArgument", "ResourceExhausted")]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_categories"], {
            "permission_denied": 1, "not_found": 1, "invalid_argument": 1, "rate_limit": 1,
        })

    def test_structured_resource_addresses_emit_only_fixed_provider_families(self):
        secret = "PRIVATE-RESOURCE-IDENTIFIER"
        addresses = [
            f'module.{secret}["{secret}"].google_artifact_registry_repository.{secret}',
            f'data.cloudflare_zone.{secret}',
            f'module.{secret}.kubernetes_manifest.{secret}[0]',
            f'helm_release.{secret}',
        ]
        records = [diagnostic("Error 403", address=address) for address in addresses]
        records.append(diagnostic(secret, severity="warning", address=f'google_storage_bucket.{secret}'))
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_provider_families"], {
            "cloudflare": 1, "google": 1, "helm": 1, "kubernetes": 1,
        })
        self.assertEqual(report["diagnostic_resource_types"], {
            "google_artifact_registry_repository": 1, "helm_release": 1,
            "kubernetes_manifest": 1, "unknown": 1,
        })
        self.assertEqual(report["diagnostic_errors"], 4)
        self.assertEqual(report["diagnostic_categories"], {"permission_denied": 4})

    def test_structured_source_context_handles_resource_data_and_provider_blocks(self):
        secret = "PRIVATE-SOURCE-CONTENT"
        contexts = [
            f'resource "google_storage_bucket" "{secret}"',
            f'data "cloudflare_zone" "{secret}"',
            'provider "kubernetes"',
            f'resource "helm_release" "{secret}"',
        ]
        records = [diagnostic("Error 403", snippet={"context": context, "code": secret,
                   "values": [{"traversal": secret, "statement": secret}]},
                   range={"filename": secret}) for context in contexts]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["diagnostic_provider_families"], {
            "cloudflare": 1, "google": 1, "helm": 1, "kubernetes": 1,
        })

    def test_unknown_absent_and_malformed_metadata_stays_unknown(self):
        secret = "PRIVATE-UNKNOWN-METADATA"
        metadata = [
            {},
            {"address": f'{secret}_resource.{secret}'},
            {"address": [f'google_storage_bucket.{secret}']},
            {"address": f'not an address google_storage_bucket.{secret}'},
            {"address": 'x' * 10000 + secret},
            {"snippet": {"context": f'provider "{secret}"', "code": secret}},
            {"snippet": {"context": [f'resource "google_storage_bucket" "{secret}"']}},
            {"snippet": secret, "range": {"filename": 'google_storage_bucket.' + secret}},
            {"provider": "google", "resource_type": "google_storage_bucket"},
        ]
        records = [diagnostic('Error 403 google_storage_bucket.' + secret, **item) for item in metadata]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_provider_families"], {"unknown": len(metadata)})
        self.assertEqual(report["diagnostic_resource_types"], {"unknown": len(metadata)})
        self.assertEqual(report["malformed_lines"], 0)
        self.assertEqual(report["diagnostic_categories"], {"permission_denied": len(metadata)})

    def test_conflicting_structured_provider_families_stays_unknown(self):
        result = self.run_classifier(diagnostic("Error 403", address="google_storage_bucket.private",
                                    snippet={"context": 'provider "cloudflare"'}))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["diagnostic_provider_families"], {"unknown": 1})
        self.assertEqual(json.loads(result.stdout)["diagnostic_resource_types"], {"unknown": 1})

    def test_google_resource_types_are_approved_and_counted_once_per_error(self):
        secret = "PRIVATE-GOOGLE-RESOURCE"
        records = [
            diagnostic("googleapi: Error 403", address=f'module.{secret}.google_project_iam_member.{secret}',
                       snippet={"context": f'resource "google_project_iam_member" "{secret}"', "code": secret}),
            diagnostic("googleapi: Error 403", snippet={"context": f'resource "google_monitoring_alert_policy" "{secret}"'},
                       range={"filename": secret}),
            diagnostic("googleapi: Error 403", address=f'data.google_storage_bucket.{secret}["{secret}"]'),
            diagnostic("googleapi: Error 403", snippet={"context": 'provider "google"'}),
        ]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_resource_types"], {
            "google_monitoring_alert_policy": 1, "google_project_iam_member": 1,
            "google_storage_bucket": 1, "unknown": 1,
        })
        self.assertEqual(report["diagnostic_provider_families"], {"google": 4})
        self.assertEqual(report["diagnostic_categories"], {"permission_denied": 4})

    def test_unknown_and_conflicting_resource_types_cannot_escape_allowlist(self):
        secret = "PRIVATE_RESOURCE_TYPE"
        records = [
            diagnostic("Error 403", address=f'google_{secret}.{secret}'),
            diagnostic("Error 403", snippet={"context": f'resource "google_{secret}" "{secret}"'}),
            diagnostic("Error 403", address=f'google_storage_bucket.{secret}',
                       snippet={"context": f'resource "google_{secret}" "{secret}"'}),
            diagnostic("Error 403", address=f'google_storage_bucket.{secret}',
                       snippet={"context": f'resource "google_monitoring_alert_policy" "{secret}"'}),
            diagnostic('Error 403 google_storage_bucket', resource_type="google_storage_bucket",
                       snippet={"context": f'resource "google_storage_bucket" "{secret}" trailing {secret}'}),
        ]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["diagnostic_resource_types"], {"unknown": len(records)})

    def test_missing_approved_type_allowlist_fails_without_exposing_path(self):
        with tempfile.TemporaryDirectory(prefix="PRIVATE-ALLOWLIST-PATH-") as tmp:
            script = Path(tmp) / SCRIPT.name
            script.write_bytes(SCRIPT.read_bytes())
            log = Path(tmp) / "diagnostic.jsonl"
            log.write_text(diagnostic("Error 403", address="google_storage_bucket.private"))
            stderr = Path(tmp) / "diagnostic.stderr"
            stderr.write_text("")
            result = subprocess.run([sys.executable, str(script), "--json-log", str(log),
                                    "--stderr-log", str(stderr), "--exit-code", "1"], text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "Unable to classify Terraform diagnostics safely\n")
        self.assertNotIn("PRIVATE-ALLOWLIST-PATH", result.stderr)

    def test_metadata_reasons_explain_unknown_without_disclosing_context(self):
        secret = "PRIVATE_METADATA_REASON"
        metadata = [
            {"address": f'google_storage_bucket.{secret}'},
            {"snippet": {"context": 'provider "google"'}},
            {"address": f'google_{secret}.{secret}'},
            {"address": f'google_storage_bucket.{secret}', "snippet": {"context": f'resource "google_project_iam_member" "{secret}"'}},
            {"address": f'google_storage_bucket.{secret}', "snippet": {"context": 'provider "cloudflare"'}},
            {},
            {"address": [secret], "snippet": {"context": secret}},
        ]
        result = self.run_classifier("\n".join(diagnostic("Error 403", **item) for item in metadata))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["diagnostic_metadata_reasons"], {
            "approved": 1, "provider_only": 1, "unapproved_type": 1,
            "conflict": 2, "missing_or_malformed": 2,
        })

    def test_committed_google_types_are_approved_without_exposing_resource_names(self):
        source = subprocess.check_output(['git', 'grep', '-h', '-E', '^(resource|data) "google_[^"]+"',
                                          'HEAD', '--', 'terraform/**/*.tf'], cwd=ROOT, text=True)
        kinds = set(re.findall(r'^(?:resource|data) "(google_[^"]+)"', source, re.MULTILINE))
        self.assertIn("google_project", kinds)
        self.assertIn("google_container_cluster", kinds)
        records = [diagnostic("Error 403", address=f'{kind}.PRIVATE_RESOURCE_NAME') for kind in sorted(kinds)]
        result = self.run_classifier("\n".join(records))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("PRIVATE_RESOURCE_NAME", result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_resource_types"], {kind: 1 for kind in kinds})
        self.assertEqual(report["diagnostic_metadata_reasons"], {"approved": len(kinds)})

    def test_all_public_provisioner_permission_literals_are_hints_not_confirmed(self):
        source = (ROOT / 'terraform/modules/security/terraform_provisioner.tf').read_text().split('resource "google_project_iam_custom_role"', 1)[0]
        permissions = set(re.findall(r'"([a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)+(?:/[A-Za-z0-9.]+)?)"', source))
        self.assertIn("iam.googleapis.com/workloadIdentityPools.getAttestationRules", permissions)
        result = self.run_classifier(diagnostic("Error 403", " ".join(sorted(permissions)) + " PRIVATE_PERMISSION_VALUE"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("PRIVATE_PERMISSION_VALUE", result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["permission_hints"], sorted(permissions))
        self.assertEqual(report["allowlisted_permissions"], [])

    def test_api_hints_are_exact_public_service_literals_including_urls(self):
        paths = subprocess.check_output(['git', 'ls-files', 'terraform/modules/**/*.tf', 'terraform/environments/**/*.tf'], cwd=ROOT, text=True).splitlines()
        services = set()
        for name in paths:
            path = Path(name)
            if 'tests' in path.parts or path.name == 'variables.tf':
                continue
            for line in (ROOT / path).read_text().splitlines():
                if not line.lstrip().startswith('#'):
                    services.update(re.findall(r'"([a-z][a-z0-9-]*\.googleapis\.com)"', line))
        result = self.run_classifier(diagnostic("Error 403", " ".join(f'https://{service}/v1/PRIVATE_API_PATH' for service in sorted(services))))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("PRIVATE_API_PATH", result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["api_service_hints"], sorted(services))

    def test_hint_boundaries_unknowns_and_non_error_fields_are_private(self):
        secret = "PRIVATE_HINT_VALUE"
        permission = "iam.googleapis.com/workloadIdentityPools.getAttestationRules"
        service = "compute.googleapis.com"
        error = diagnostic("Error 403", f'{secret}{permission} {secret}-{permission}.{secret} {secret}-{service} {service}.{secret} {secret}.googleapis.com',
                           snippet={"context": 'provider "google"', "code": permission + " " + service},
                           range={"filename": permission + service}, permission=permission, service=service)
        warning = diagnostic(permission, service, severity="warning")
        planned = json.dumps({"type": "planned_change", "change": {"permission": permission, "service": service}})
        result = self.run_classifier("\n".join([error, warning, planned]), stderr=permission + service)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["permission_hints"], [])
        self.assertEqual(report["api_service_hints"], [])
        quoted = self.run_classifier(diagnostic("Error 403", f'Permission "{permission}" denied; {permission}; https://{service}/v1/{secret}'))
        self.assertEqual(quoted.returncode, 0, quoted.stderr)
        self.assertNotIn(secret, quoted.stdout + quoted.stderr)
        report = json.loads(quoted.stdout)
        self.assertEqual(report["permission_hints"], [permission])
        self.assertEqual(report["api_service_hints"], [service, "iam.googleapis.com"])
        self.assertEqual(report["allowlisted_permissions"], [])

    def test_stderr_only_failure_and_absent_diagnostics_are_explicit(self):
        result = self.run_classifier("", "fatal: context deadline exceeded\nprivate stderr content")
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_errors"], 0)
        self.assertEqual(report["stderr_hints"], ["timeout"])
        self.assertTrue(report["diagnostics_missing"])
        self.assertNotIn("private stderr content", result.stdout + result.stderr)
        unknown = self.run_classifier("", "opaque private provider failure")
        report = json.loads(unknown.stdout)
        self.assertEqual(report["stderr_hints"], [])
        self.assertTrue(report["stderr_unclassified"])
        self.assertTrue(report["diagnostics_missing"])
        self.assertNotIn("opaque", unknown.stdout + unknown.stderr)

    def test_invalid_lines_and_failed_run_without_output_are_safe(self):
        result = self.run_classifier("not-json-private\n" + json.dumps({"type": "diagnostic", "diagnostic": {"severity": "error", "detail": ["private"]}}))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["diagnostics_missing"])
        self.assertEqual(report["malformed_lines"], 2)
        self.assertNotIn("private", result.stdout + result.stderr)

    def test_successful_plan_does_not_infer_failure_from_stderr(self):
        result = self.run_classifier(json.dumps({"type": "planned_change", "change": {"timeout": "10m"}}), "WARNING: previous request timed out", exit_code=0)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostic_errors"], 0)
        self.assertEqual(report["stderr_hints"], [])
        self.assertFalse(report["diagnostics_missing"])
        self.assertFalse(report["stderr_unclassified"])

    def test_missing_files_do_not_leak_path(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--json-log", "/secret/path/DO_NOT_PRINT", "--stderr-log", "/bad", "--exit-code", "1"], text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("DO_NOT_PRINT", result.stdout + result.stderr)

    def test_bad_arguments_are_not_echoed(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--json-log", "x", "--stderr-log", "y", "--exit-code", "DO_NOT_PRINT"], text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("DO_NOT_PRINT", result.stdout + result.stderr)

    def test_pathological_json_is_reported_without_echoing_content(self):
        result = self.run_classifier("[" * 5000 + "private-value" + "]" * 5000)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["malformed_lines"], 1)
        self.assertNotIn("private-value", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
