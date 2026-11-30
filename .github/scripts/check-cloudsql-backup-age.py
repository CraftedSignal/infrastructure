#!/usr/bin/env python3
"""Report whether a recent successful automated Cloud SQL backup exists."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import sys


def parse_timestamp(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("backup timestamp has no timezone")
    return timestamp.astimezone(timezone.utc)


def check_backup_age(backups, now, max_age_hours):
    if not isinstance(backups, list):
        raise ValueError("BackupRuns response must be a JSON list")

    successful_times = []
    for backup in backups:
        if not isinstance(backup, dict):
            continue
        if backup.get("type") != "AUTOMATED" or backup.get("status") != "SUCCESSFUL":
            continue
        timestamp = backup.get("endTime") or backup.get("startTime")
        if timestamp:
            successful_times.append(parse_timestamp(timestamp))

    max_age_seconds = int(timedelta(hours=max_age_hours).total_seconds())
    if not successful_times:
        return {
            "status": "stale",
            "reason": "no_successful_automated_backup",
            "max_age_seconds": max_age_seconds,
        }

    age_seconds = int((now - max(successful_times)).total_seconds())
    if age_seconds < -300:
        raise ValueError("latest successful backup timestamp is unexpectedly in the future")
    age_seconds = max(age_seconds, 0)
    result = {
        "status": "healthy" if age_seconds <= max_age_seconds else "stale",
        "backup_age_seconds": age_seconds,
        "max_age_seconds": max_age_seconds,
    }
    if result["status"] == "stale":
        result["reason"] = "successful_automated_backup_exceeds_age_limit"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-age-hours", type=float, default=36)
    parser.add_argument("--now", help="Override the current time (ISO 8601) for tests")
    args = parser.parse_args()
    if args.max_age_hours <= 0:
        parser.error("--max-age-hours must be positive")

    try:
        backups = json.load(sys.stdin)
        now = parse_timestamp(args.now) if args.now else datetime.now(timezone.utc)
        result = check_backup_age(backups, now, args.max_age_hours)
    except (json.JSONDecodeError, OSError, TypeError, ValueError):
        result = {"status": "check_error", "reason": "invalid_backup_runs_response"}

    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())