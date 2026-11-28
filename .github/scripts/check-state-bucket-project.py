#!/usr/bin/env python3
"""Fail closed unless a state bucket belongs to its expected GCP project."""

import json
import sys


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print("Expected the numeric project number for the state bucket.", file=sys.stderr)
        return 2

    try:
        bucket = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        print("Could not read the state bucket metadata.", file=sys.stderr)
        return 1

    if not isinstance(bucket, dict):
        print("The state bucket metadata has an invalid shape.", file=sys.stderr)
        return 1

    actual_project_number = str(bucket.get("projectNumber", ""))
    if actual_project_number != sys.argv[1]:
        print(
            "The Terraform state bucket is not owned by the project whose audit sink is configured.",
            file=sys.stderr,
        )
        return 1

    print("The Terraform state bucket is owned by the audited project.")
    return 0


if __name__ == "__main__":
    sys.exit(main())