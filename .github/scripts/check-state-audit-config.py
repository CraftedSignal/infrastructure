#!/usr/bin/env python3
"""Fail closed unless Cloud Storage data-access audit logs are enabled."""

import json
import sys


REQUIRED_LOG_TYPES = {"DATA_READ", "DATA_WRITE"}


def configured_log_types(policy):
    configured = set()
    exempted = set()
    for audit_config in policy.get("auditConfigs", []):
        service = audit_config.get("service")
        if service not in {"storage.googleapis.com", "allServices"}:
            continue
        for log_config in audit_config.get("auditLogConfigs", []):
            log_type = log_config.get("logType")
            if service == "storage.googleapis.com" and log_type in REQUIRED_LOG_TYPES:
                configured.add(log_type)
            if log_type in REQUIRED_LOG_TYPES:
                exempted.update(log_config.get("exemptedMembers", []))
    return configured, exempted


def main():
    try:
        policy = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        print("Could not read the shared project's IAM audit configuration.", file=sys.stderr)
        return 1

    configured, exempted = configured_log_types(policy)
    if not REQUIRED_LOG_TYPES.issubset(configured) or exempted:
        print(
            "Cloud Storage DATA_READ and DATA_WRITE audit logging must be enabled without exemptions.",
            file=sys.stderr,
        )
        return 1

    print("Cloud Storage data-access audit logging is enabled without exemptions.")
    return 0


if __name__ == "__main__":
    sys.exit(main())