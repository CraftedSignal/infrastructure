#!/usr/bin/env python3
"""Check actual ADC role/sink permissions; never grant access or print tokens."""
import argparse
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request


READ = frozenset({"iam.roles.get", "logging.sinks.get"})
WRITE = frozenset({"iam.roles.create", "iam.roles.update", "logging.sinks.create", "logging.sinks.update"})


def evaluate(permissions, phase):
    if phase not in {"bootstrap", "steady"}:
        raise ValueError("Unknown readiness phase")
    required = READ | WRITE if phase == "bootstrap" else READ
    missing = sorted(required - permissions)
    unexpected = sorted(WRITE & permissions) if phase == "steady" else []
    return missing, unexpected


def probe(org_id, deadline):
    if not re.fullmatch(r"[1-9][0-9]{5,19}", org_id):
        raise RuntimeError("Invalid organization ID; no credentials requested.")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("Permission probe budget expired.")
    # This gcloud command honors persisted impersonation; Terraform's ADC does not.
    # Check without changing the operator's configuration or disclosing its value.
    try:
        configuration = subprocess.run(
            ["gcloud", "config", "get-value", "auth/impersonate_service_account"],
            capture_output=True, text=True, check=False, timeout=min(30, remaining),
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Cannot verify effective gcloud impersonation configuration.") from None
    if configuration.returncode:
        raise RuntimeError("Cannot verify effective gcloud impersonation configuration.")
    if configuration.stdout.strip() not in {"", "(unset)"}:
        raise RuntimeError("Refusing gcloud impersonation: use the same unoverridden ADC as Terraform.")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("Permission probe budget expired.")
    try:
        result = subprocess.run(
            ["gcloud", "auth", "application-default", "print-access-token"],
            capture_output=True, text=True, check=False, timeout=min(30, remaining),
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Application Default Credentials are unavailable.") from None
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("Application Default Credentials are unavailable.")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("Permission probe budget expired.")
    request = urllib.request.Request(
        "https://cloudresourcemanager.googleapis.com/v3/organizations/" + org_id + ":testIamPermissions",
        data=json.dumps({"permissions": sorted(READ | WRITE)}).encode(),
        headers={"Authorization": "Bearer " + result.stdout.strip(), "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=min(20, remaining)) as response:
            data = json.load(response)
        permissions = data.get("permissions", [])
        if not isinstance(permissions, list) or not all(isinstance(item, str) for item in permissions):
            raise ValueError("invalid permissions response")
    except urllib.error.HTTPError as error:
        raise RuntimeError("Permission probe returned HTTP " + str(error.code) + ".") from None
    except (OSError, ValueError, TypeError, AttributeError):
        raise RuntimeError("Permission probe could not read a valid Google response.") from None
    return set(permissions) & (READ | WRITE)


def wait(org_id, phase, timeout_seconds):
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            permissions = probe(org_id, deadline)
        except RuntimeError as error:
            print(str(error))
            return 1
        missing, unexpected = evaluate(permissions, phase)
        if not missing and not unexpected:
            print(phase.capitalize() + " role/sink permissions verified with ADC.")
            return 0
        detail = "missing=" + ",".join(missing) + "; unexpected_writes=" + ",".join(unexpected)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print("Timed out waiting for ADC permissions: " + detail)
            return 1
        print("Waiting for ADC permissions: " + detail, flush=True)
        time.sleep(min(10, remaining))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org-id", required=True)
    parser.add_argument("--phase", choices=["bootstrap", "steady"], required=True)
    parser.add_argument("--timeout-seconds", type=int, default=300)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[1-9][0-9]{5,19}", args.org_id):
        parser.error("--org-id must be a numeric organization ID")
    if not 1 <= args.timeout_seconds <= 600:
        parser.error("--timeout-seconds must be between 1 and 600")
    overrides = [
        "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CREDENTIALS", "GOOGLE_OAUTH_ACCESS_TOKEN",
        "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT", "GOOGLE_CLOUD_KEYFILE_JSON", "GCLOUD_KEYFILE_JSON",
        "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT",
    ]
    if any(os.environ.get(name) for name in overrides):
        print("Refusing credential overrides: use the same unoverridden ADC as the shared Terraform provider.")
        return 1
    return wait(args.org_id, args.phase, args.timeout_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
