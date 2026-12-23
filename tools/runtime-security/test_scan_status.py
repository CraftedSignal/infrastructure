import json
from pathlib import Path
import tempfile
import unittest

import scan_status


def entry(summary, scan="failure", archive="success", run="4242424242", attempt="1"):
    with tempfile.TemporaryDirectory() as root:
        if summary is not None:
            text = summary if isinstance(summary, str) else json.dumps(summary)
            (Path(root) / "summary.json").write_text(text)
        return scan_status.status_entry(Path(root), scan, archive, run, attempt)


class ScanStatusTest(unittest.TestCase):
    def test_passed_scan_and_archive_report_success_without_reason(self):
        self.assertEqual(
            entry({"passed": True, "complete": True, "high_critical": 0, "issues": []}, scan="success"),
            {"status": "success", "reason": "", "run_id": "4242424242", "run_attempt": "1"})

    def test_failure_names_each_distinct_issue_code_once_in_stable_order(self):
        summary = {"passed": False, "complete": False, "high_critical": 0, "issues": [
            {"code": "git_pin_drift", "resource": "gke/ns/pod-b", "actual": "registry/image@sha256:" + "a" * 64},
            {"code": "first_party_git_pin_missing", "resource": "gke/ns/pod-a"},
            {"code": "git_pin_drift", "resource": "gke/ns/pod-c"}]}
        self.assertEqual(entry(summary)["reason"], "first_party_git_pin_missing,git_pin_drift")

    def test_findings_are_named_without_their_count_or_identity(self):
        summary = {"passed": False, "complete": True, "high_critical": 6, "issues": []}
        self.assertEqual(entry(summary)["reason"], "high_critical_vulnerabilities")
        summary["issues"] = [{"code": "command_failed", "image": "registry/private@sha256:" + "b" * 64}]
        self.assertEqual(entry(summary)["reason"], "command_failed,high_critical_vulnerabilities")

    def test_only_fixed_codes_leave_the_private_report(self):
        summary = {"passed": False, "issues": [
            {"code": "registry/private-image@sha256:" + "c" * 64}, {"code": "Has Spaces"}, {"code": ""},
            {"code": 7}, {"resource": "gke/ns/pod"}, "not-an-object", {"code": "x" * 65}]}
        result = entry(summary)
        self.assertEqual(result["reason"], "unrecognized_issue")
        self.assertNotIn("private", json.dumps(result))

    def test_missing_unreadable_or_malformed_summary_still_reports_why(self):
        for summary in [None, "{not json", "[]", '"text"', json.dumps({"issues": "none"}), "[" * 200_000]:
            with self.subTest(summary=summary):
                self.assertEqual(entry(summary)["reason"], "scan_failed_without_summary")

    def test_failed_scan_whose_summary_names_no_cause_is_reported_as_unclassified(self):
        for summary in [{"passed": True, "issues": []}, {"passed": False, "issues": [], "high_critical": 0},
                        {"passed": False, "issues": [], "high_critical": True}]:
            with self.subTest(summary=summary):
                self.assertEqual(entry(summary)["reason"], "scan_failed_unclassified")

    def test_scan_that_never_ran_is_distinct_from_a_failed_scan(self):
        for outcome in ["skipped", "cancelled", ""]:
            with self.subTest(outcome=outcome):
                result = entry(None, scan=outcome, archive="skipped")
                self.assertEqual((result["status"], result["reason"]), ("failure", "private_archive_failed,scan_not_run"))

    def test_archive_failure_fails_a_passed_scan_and_is_added_to_scan_reasons(self):
        passed = {"passed": True, "complete": True, "high_critical": 0, "issues": []}
        result = entry(passed, scan="success", archive="failure")
        self.assertEqual((result["status"], result["reason"]), ("failure", "private_archive_failed"))
        failed = {"passed": False, "issues": [{"code": "git_pin_drift"}]}
        self.assertEqual(entry(failed, archive="failure")["reason"], "git_pin_drift,private_archive_failed")

    def test_reason_is_bounded(self):
        summary = {"passed": False, "issues": [{"code": "code_%02d" % index} for index in range(40)]}
        reason = entry(summary)["reason"].split(",")
        self.assertEqual(len(reason), scan_status.MAX_CODES + 1)
        self.assertEqual(reason[-1], "more_issue_codes")
        self.assertLessEqual(len(",".join(reason)), 1024)

    def test_oversized_summary_is_not_parsed(self):
        summary = json.dumps({"passed": False, "issues": [{"code": "git_pin_drift"}], "padding": "x" * scan_status.MAX_SUMMARY_BYTES})
        self.assertEqual(entry(summary)["reason"], "scan_failed_without_summary")

    def test_invalid_run_identity_is_rejected(self):
        for run, attempt in [("x", "1"), ("1/2", "1"), ("1", "0"), ("1", "a"), ("", "1")]:
            with self.subTest(run=run, attempt=attempt), self.assertRaises(ValueError):
                entry({"passed": True, "issues": []}, scan="success", run=run, attempt=attempt)


if __name__ == "__main__":
    unittest.main()
