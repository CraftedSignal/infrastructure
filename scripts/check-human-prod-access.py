#!/usr/bin/env python3
"""Read-only audit gate: consume `gcloud projects get-iam-policy --format=json`.

IAM member resources do not enforce absence after an imported member is
destroyed. Run this gate alongside Terraform drift checks to catch re-grants.
This checks direct project bindings; review inherited and group access too.
"""

import json
import sys


def violations(policy):
    findings = []
    for binding in policy["bindings"]:
        if not isinstance(binding, dict) or not isinstance(binding.get("role"), str) or not isinstance(binding.get("members"), list):
            raise ValueError("expected IAM binding role and member list")
        if not all(isinstance(member, str) for member in binding["members"]):
            raise ValueError("expected IAM member strings")
        if binding["role"] not in {
            "roles/owner", "roles/editor", "roles/admin", "roles/writer"
        }:
            continue
        for member in binding["members"]:
            # Groups and domains can convey human privileges too. Conditions
            # do not exempt basic roles: these are never our PAM entitlements.
            if member.startswith(("user:", "group:", "domain:", "principal:", "principalSet:")) or member in {
                "allUsers", "allAuthenticatedUsers"
            }:
                findings.append(f"{binding['role']} {member}")
    return findings


def main():
    if sys.argv[1:] == ["--self-test"]:
        assert not violations({"bindings": []})
        for member in ["user:a@example.com", "group:ops@example.com", "allUsers", "domain:example.com"]:
            assert violations({"bindings": [{"role": "roles/owner", "members": [member]}]})
            assert violations({"bindings": [{"role": "roles/editor", "members": [member], "condition": {"expression": "true"}}]})
        assert not violations({"bindings": [{"role": "roles/container.admin", "members": ["user:a@example.com"], "condition": {"title": "Created by: PAM"}}]})
        assert not violations({"bindings": [{"role": "roles/owner", "members": ["serviceAccount:automation@example.iam.gserviceaccount.com"]}]})
        print("Human access audit self-tests passed")
        return 0
    if sys.argv[1:]:
        print("Usage: check-human-prod-access.py [--self-test] < project-policy.json", file=sys.stderr)
        return 2
    try:
        policy = json.load(sys.stdin)
        if not isinstance(policy, dict) or not isinstance(policy.get("bindings"), list):
            raise ValueError("expected complete project IAM policy with bindings")
        findings = violations(policy)
    except (ValueError, KeyError, TypeError) as error:
        print(f"Invalid IAM policy: {error}", file=sys.stderr)
        return 2
    if findings:
        print("Forbidden direct human production privileges:", file=sys.stderr)
        print("\n".join(findings), file=sys.stderr)
        return 1
    print("No direct human production Owner/Editor/Admin/Writer bindings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
