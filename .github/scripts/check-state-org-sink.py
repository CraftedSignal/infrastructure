#!/usr/bin/env python3
"""Fail closed unless the independent organization audit sink is correctly routed."""

import json
import sys


REQUIRED_FILTER_FRAGMENTS = (
    "craftedsignal-tfstate",
    "craftedsignal-tfstate-shared-671785339580",
    "craftedsignal-tfstate-prod-589210153874",
    "cloudaudit.googleapis.com/data_access",
    "storage.buckets.setIamPolicy",
    "storage.setIamPermissions",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "serviceusage.googleapis.com",
)


def main():
    if len(sys.argv) != 3 or not sys.argv[1] or not sys.argv[2].startswith("serviceAccount:"):
        print("Expected the shared project ID and organization sink service-account writer identity.", file=sys.stderr)
        return 2

    try:
        sink = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        print("Could not read the organization audit sink configuration.", file=sys.stderr)
        return 1

    if not isinstance(sink, dict):
        print("The organization audit sink metadata has an invalid shape.", file=sys.stderr)
        return 1

    expected_destination = (
        f"logging.googleapis.com/projects/{sys.argv[1]}"
        "/locations/europe-west1/buckets/terraform-state-audit"
    )
    sink_filter = sink.get("filter", "")
    if not isinstance(sink_filter, str):
        sink_filter = ""
    valid = all(
        (
            sink.get("name") == "terraform-state-audit-org",
            sink.get("destination") == expected_destination,
            sink.get("includeChildren") is True,
            sink.get("disabled", False) is False,
            sink.get("interceptChildren", False) is False,
            sink.get("exclusions", []) == [],
            sink.get("writerIdentity") == sys.argv[2],
            all(fragment in sink_filter for fragment in REQUIRED_FILTER_FRAGMENTS),
        )
    )
    if not valid:
        print(
            "The organization sink must include child projects and route state access and audit configuration events to the locked shared audit bucket.",
            file=sys.stderr,
        )
        return 1

    print("The independent organization state-audit sink is correctly routed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())