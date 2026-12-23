#!/usr/bin/env python3
"""Read-only audit gate: consume `gcloud projects get-iam-policy --format=json`.

IAM member resources do not enforce absence after an imported member is
destroyed. Run this gate alongside Terraform drift checks to catch re-grants.
This checks direct project bindings; review inherited and group access too.

Exit status: 0 no finding, 1 forbidden privilege, 2 unusable input, 3 the only
finding is the Owner that migration stage 1 still tracks (--stage-one-config).
"""

import json
import os
import re
import sys

BASIC_ROLES = {"roles/owner", "roles/editor", "roles/admin", "roles/writer"}
TRACKED_OWNER_ONLY = 3
OPERATOR_ENVIRONMENT = "HUMAN_OPERATOR_EMAIL"
STAGE_ONE_DEFAULT = re.compile(r'^variable\s+"human_owner_migration_adopt"\s*\{[^{}]*?^\s*default\s*=\s*(true|false)\s*$', re.M)


def violations(policy):
    """Every direct human basic-role membership as (role, member, conditional)."""
    findings = []
    for binding in policy["bindings"]:
        if not isinstance(binding, dict) or not isinstance(binding.get("role"), str) or not isinstance(binding.get("members"), list):
            raise ValueError("expected IAM binding role and member list")
        if not all(isinstance(member, str) for member in binding["members"]):
            raise ValueError("expected IAM member strings")
        if binding["role"] not in BASIC_ROLES:
            continue
        for member in binding["members"]:
            # Groups and domains can convey human privileges too. Conditions
            # do not exempt basic roles: these are never our PAM entitlements.
            if member.startswith(("user:", "group:", "domain:", "principal:", "principalSet:")) or member in {
                "allUsers", "allAuthenticatedUsers"
            }:
                findings.append((binding["role"], member, "condition" in binding))
    return findings


def tracked_owner(config_path):
    """The one membership stage 1 keeps, or None once it no longer applies.

    Terraform tracks the operator's unconditional Owner only while the committed
    default of human_owner_migration_adopt is true. An unreadable file, a
    rewritten variable or an unset operator all mean: no exception.
    """
    try:
        with open(config_path, encoding="utf-8") as source:
            default = STAGE_ONE_DEFAULT.search(source.read())
    except OSError:
        return None
    operator = os.environ.get(OPERATOR_ENVIRONMENT, "")
    if not default or default.group(1) != "true" or not re.fullmatch(r"[^\s:@*]+@[^\s:@*]+", operator):
        return None
    return ("roles/owner", f"user:{operator}".casefold(), False)


def self_test():
    assert not violations({"bindings": []})
    for member in ["user:a@example.com", "group:ops@example.com", "allUsers", "domain:example.com"]:
        assert violations({"bindings": [{"role": "roles/owner", "members": [member]}]})
        assert violations({"bindings": [{"role": "roles/editor", "members": [member], "condition": {"expression": "true"}}]})
    assert not violations({"bindings": [{"role": "roles/container.admin", "members": ["user:a@example.com"], "condition": {"title": "Created by: PAM"}}]})
    assert not violations({"bindings": [{"role": "roles/owner", "members": ["serviceAccount:automation@example.iam.gserviceaccount.com"]}]})
    print("Human access audit self-tests passed")


def main():
    arguments = sys.argv[1:]
    if arguments == ["--self-test"]:
        self_test()
        return 0
    tracked = None
    if len(arguments) == 2 and arguments[0] == "--stage-one-config":
        tracked = tracked_owner(arguments[1])
    elif arguments:
        print("Usage: check-human-prod-access.py [--self-test | --stage-one-config human_access.tf] < project-policy.json", file=sys.stderr)
        return 2
    try:
        policy = json.load(sys.stdin)
        if not isinstance(policy, dict) or not isinstance(policy.get("bindings"), list):
            raise ValueError("expected complete project IAM policy with bindings")
        findings = violations(policy)
    except (ValueError, KeyError, TypeError) as error:
        print(f"Invalid IAM policy: {error}", file=sys.stderr)
        return 2
    forbidden = [finding for finding in findings if (finding[0], finding[1].casefold(), finding[2]) != tracked]
    if forbidden:
        print("Forbidden direct human production privileges:", file=sys.stderr)
        print("\n".join(f"{role} {member}{' (conditional)' if conditional else ''}" for role, member, conditional in forbidden), file=sys.stderr)
        return 1
    if findings:
        print("Only the standing Owner that migration stage 1 tracks remains")
        return TRACKED_OWNER_ONLY
    print("No direct human production Owner/Editor/Admin/Writer bindings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
