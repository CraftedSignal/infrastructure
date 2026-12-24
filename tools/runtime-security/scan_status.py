#!/usr/bin/env python3
"""Build the status entry one scanner run sends to Cloud Logging.

The entry says why a run failed, with fixed diagnostic codes only. Images,
resources, findings and counts stay in the private report.
"""
import argparse
import json
from pathlib import Path
import re

MAX_CODES = 8
MAX_SUMMARY_BYTES = 1024 * 1024
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
RUN_ID = re.compile(r"[1-9][0-9]{0,19}")
ATTEMPT = re.compile(r"[1-9][0-9]{0,9}")


def read_summary(directory):
    """Return the scanner summary, or None when it is absent or unusable."""
    path = directory / "summary.json"
    try:
        if path.stat().st_size > MAX_SUMMARY_BYTES:
            return None
        summary = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(summary, dict) or not isinstance(summary.get("issues", []), list):
        return None
    return summary


def scan_codes(summary):
    codes = set()
    for issue in summary.get("issues", []):
        code = issue.get("code") if isinstance(issue, dict) else None
        codes.add(code if isinstance(code, str) and CODE.fullmatch(code) else "unrecognized_issue")
    high = summary.get("high_critical")
    if type(high) is int and high > 0:
        codes.add("high_critical_vulnerabilities")
    return codes or {"scan_failed_unclassified"}


def status_entry(directory, scan_outcome, archive_outcome, run_id, attempt):
    if not RUN_ID.fullmatch(run_id) or not ATTEMPT.fullmatch(attempt):
        raise ValueError("invalid run identity")
    codes = set()
    if scan_outcome == "failure":
        summary = read_summary(directory)
        codes |= scan_codes(summary) if summary is not None else {"scan_failed_without_summary"}
    elif scan_outcome != "success":
        codes.add("scan_not_run")
    if archive_outcome != "success":
        codes.add("private_archive_failed")
    reason = sorted(codes)
    if len(reason) > MAX_CODES:
        reason = reason[:MAX_CODES] + ["more_issue_codes"]
    return {"status": "failure" if codes else "success", "reason": ",".join(reason),
            "run_id": run_id, "run_attempt": attempt}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--scan-outcome", required=True)
    parser.add_argument("--archive-outcome", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    args = parser.parse_args()
    print(json.dumps(status_entry(args.directory, args.scan_outcome, args.archive_outcome, args.run_id, args.attempt),
                     separators=(",", ":")))


if __name__ == "__main__":
    main()
