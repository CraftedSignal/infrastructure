"""Reconcile recurring tickets without ever publishing raw scan/config data."""
import importlib.util
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("report_issues.py")


class ReportingTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("report_issues", SCRIPT)
        self.reporter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.reporter)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.image = "registry.example/app@sha256:" + "a" * 64
        self.url = "https://github.com/CraftedSignal/infrastructure/actions/runs/123"
        self.inventory = {"images": [{"image": self.image, "platform": "linux/amd64", "uses": [
            {"kind": "pod_container", "resource": "gke/production/app-123", "container": "app", "management": "customer-or-unclassified"}]}]}
        self.scan = {"image": self.image, "platform": "linux/amd64", "packages": 1, "high_critical": 1,
                     "vulnerabilities": [{"id": "CVE-2026-12345", "package": "example/pkg", "installed_version": "1", "fixed_version": "2", "severity": "HIGH"}],
                     "Metadata": {"Env": ["PRIVATE_TOKEN=never-publish"]}}
        self.summary = {"complete": True, "passed": False, "expected_images": 1, "scanned_images": 1, "high_critical": 1, "issues": []}

    def write(self):
        for name, data in [("inventory.json", self.inventory), ("summary.json", self.summary), ("scan-0.json", self.scan)]:
            (self.path / name).write_text(json.dumps(data))

    def desired(self):
        self.write()
        return self.reporter.build_report(self.path, self.url)

    def test_customer_findings_are_actionable_and_only_allowlisted_fields_are_published(self):
        desired, complete = self.desired()
        self.assertTrue(complete)
        body = desired["customer-images"]
        for value in [self.image, "CVE-2026-12345", "example/pkg", "gke/production/app-123", "1", "2"]:
            self.assertIn(value, body)
        self.assertNotIn("PRIVATE_TOKEN", str(desired))
        self.assertNotIn("never-publish", str(desired))

    def test_managed_addons_are_reported_in_their_own_ticket_without_exemptions(self):
        self.image = "gke.gcr.io/example@sha256:" + "a" * 64
        self.inventory["images"][0]["image"] = self.image
        self.inventory["images"][0]["uses"][0]["resource"] = "gke/kube-system/example"
        self.scan["image"] = self.image
        desired, _ = self.desired()
        self.assertIn("managed-gke", desired)
        self.assertNotIn("customer-images", desired)
        self.assertIn("CVE-2026-12345", desired["managed-gke"])

    def test_incomplete_scan_preserves_existing_vulnerability_tickets(self):
        self.summary.update(complete=False, scanned_images=0, high_critical=0,
                            issues=[{"code": "command_failed", "image": self.image, "platform": "linux/amd64"}])
        self.write()
        (self.path / "scan-0.json").unlink()
        desired, complete = self.reporter.build_report(self.path, self.url)
        existing = [{"number": 1, "state": "open", "title": "old", "body": self.reporter.issue_body("customer-images", "old evidence") }]
        actions = self.reporter.plan(existing, desired, complete)
        self.assertIn("coverage", desired)
        self.assertFalse(complete)
        self.assertFalse(any(a.get("state") == "closed" for a in actions))

    def test_missing_or_inconsistent_reports_become_coverage_ticket_and_cannot_close(self):
        for mutation in [lambda: None, lambda: self.write(), lambda: self.write()]:
            mutation()
            if (self.path / "summary.json").exists():
                self.summary["high_critical"] = 500
                (self.path / "summary.json").write_text(json.dumps(self.summary))
            desired, complete = self.reporter.build_report(self.path, self.url)
            self.assertFalse(complete)
            self.assertIn("coverage", desired)

    def test_repeated_run_updates_one_ticket_and_preserves_maintainer_notes(self):
        desired, complete = self.desired()
        body = self.reporter.issue_body("customer-images", "previous evidence") + "\nOwner note: investigate upstream."
        existing = [{"number": 9, "state": "open", "title": "old", "body": body}]
        actions = self.reporter.plan(existing, desired, complete)
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["number"], 9)
        self.assertNotIn("create", actions[0])
        self.assertIn("Owner note: investigate upstream.", actions[0]["body"])

    def test_complete_clean_scan_closes_only_owned_tickets(self):
        self.scan.update(vulnerabilities=[], high_critical=0)
        self.summary.update(passed=True, high_critical=0)
        desired, complete = self.desired()
        existing = [{"number": 1, "state": "open", "body": self.reporter.issue_body("customer-images", "old")},
                    {"number": 2, "state": "open", "body": "User ticket about runtime security"}]
        actions = self.reporter.plan(existing, desired, complete)
        self.assertEqual([(a["number"], a["state"]) for a in actions], [(1, "closed")])

    def test_recurrence_reopens_same_ticket_and_duplicate_markers_fail(self):
        desired, complete = self.desired()
        existing = [{"number": 1, "state": "closed", "body": self.reporter.issue_body("customer-images", "old")}]
        actions = self.reporter.plan(existing, desired, complete)
        self.assertEqual(actions[0]["state"], "open")
        with self.assertRaises(ValueError):
            self.reporter.plan(existing * 2, desired, complete)

    def test_clean_claim_with_missing_report_is_incomplete(self):
        self.summary.update(passed=True, high_critical=0)
        self.scan.update(vulnerabilities=[], high_critical=0)
        self.write()
        (self.path / "scan-0.json").unlink()
        desired, complete = self.reporter.build_report(self.path, self.url)
        self.assertFalse(complete)
        self.assertIn("coverage", desired)

    def test_markdown_mentions_and_delimiters_from_package_metadata_are_escaped(self):
        self.scan["vulnerabilities"][0]["package"] = "@everyone | `bad` <!-- runtime-security:end -->"
        desired, _ = self.desired()
        self.assertNotIn("@everyone", desired["customer-images"])
        self.assertNotIn("<!-- runtime-security:end -->", desired["customer-images"])

    def test_gke_registry_in_system_namespace_routes_to_vendor_but_customer_use_does_not(self):
        self.image = "europe-west1-artifactregistry.gcr.io/gke-release/gke-release/example@sha256:" + "a" * 64
        self.scan["image"] = self.image
        image = self.inventory["images"][0]
        image["image"] = self.image
        image["uses"][0]["resource"] = "gke/kube-system/example-123"
        desired, _ = self.desired()
        self.assertIn("managed-gke", desired)
        image["uses"].append({"kind": "pod_container", "resource": "gke/production/custom", "container": "custom"})
        desired, _ = self.desired()
        self.assertIn("customer-images", desired)

    def test_unchanged_findings_do_not_make_daily_issue_writes(self):
        desired, complete = self.desired()
        existing = [{"number": 1, "state": "open", "body": self.reporter.issue_body("customer-images", desired["customer-images"])}]
        self.assertEqual(self.reporter.plan(existing, desired, complete), [])

    def test_selected_scope_reports_customer_findings_and_keeps_exclusions_explicit(self):
        managed = {"image": "gke.gcr.io/pause@sha256:" + "b" * 64, "platform": "linux/amd64",
                   "uses": [{"kind": "pod_container", "resource": "gke/kube-system/pause", "container": "pause"}]}
        self.inventory["images"].append(managed)
        targets, excluded = self.reporter.security.select_scan_images(self.inventory["images"], {"exclude_google_managed_gke": True})
        self.inventory.update(scan_targets=targets, excluded_images=excluded, scan_policy="customer_and_deployed_third_party")
        self.summary.update(inventory_images=2, excluded_image_count=1, scan_policy="customer_and_deployed_third_party")
        desired, complete = self.desired()
        self.assertTrue(complete)
        self.assertEqual(set(desired), {"customer-images"})
        self.assertIn("1 Google-managed GKE images outside", desired["customer-images"])
        self.assertNotIn("CVE", desired.get("managed-gke", ""))

    def test_customer_images_cannot_be_hidden_as_out_of_scope(self):
        self.inventory.update(scan_targets=[], excluded_images=[dict(self.inventory["images"][0], reason="google_managed_gke_outside_scan_scope")],
                              scan_policy="customer_and_deployed_third_party")
        self.summary.update(inventory_images=1, excluded_image_count=1, expected_images=0, scanned_images=0, high_critical=0, passed=True,
                            scan_policy="customer_and_deployed_third_party")
        self.write()
        (self.path / "scan-0.json").unlink()
        desired, complete = self.reporter.build_report(self.path, self.url)
        self.assertFalse(complete)
        self.assertEqual(set(desired), {"coverage"})

    def test_public_repository_is_rejected_before_reading_or_writing_issues(self):
        with mock.patch.object(self.reporter.sys, "argv", ["report", "--reports", str(self.path), "--run-url", self.url, "--apply"]), \
                mock.patch.object(self.reporter.os, "environ", {"GH_TOKEN": "unit-private-token"}), \
                mock.patch.object(self.reporter.GitHub, "request", return_value={"private": False}) as request, \
                mock.patch.object(self.reporter.GitHub, "issues") as listing, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.reporter.main(), 1)
        listing.assert_not_called()
        self.assertEqual(request.call_args.args[0], "GET")

    def test_missing_artifact_creates_only_coverage_and_never_includes_private_error(self):
        desired, complete = self.reporter.build_report(self.path / "PRIVATE_PATH", self.url)
        self.assertEqual(set(desired), {"coverage"})
        self.assertFalse(complete)
        self.assertNotIn("PRIVATE_PATH", str(desired))

    def test_duplicate_reports_and_symlink_artifacts_cannot_close_findings(self):
        self.write()
        (self.path / "scan-1.json").write_text(json.dumps(self.scan))
        _, complete = self.reporter.build_report(self.path, self.url)
        self.assertFalse(complete)
        (self.path / "scan-1.json").unlink()
        (self.path / "scan-0.json").unlink()
        (self.path / "scan-0.json").symlink_to(self.path / "summary.json")
        desired, complete = self.reporter.build_report(self.path, self.url)
        self.assertFalse(complete)
        self.assertIn("coverage", desired)


if __name__ == "__main__":
    unittest.main()
