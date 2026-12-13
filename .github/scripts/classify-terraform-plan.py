#!/usr/bin/env python3
"""Classify private Terraform JSON diagnostics without printing their contents.

Usage: classify-terraform-plan.py --json-log FILE --stderr-log FILE --exit-code N
Output is a JSON object containing only fixed keys/categories, counts, booleans,
provider families, approved resource types, and permission identifiers from
fixed allowlists. It must not be used to print or upload the input files.
Stderr matches are hints, not confirmed diagnostics.
"""

import argparse
import collections
import json
from pathlib import Path
import re
import runpy
import sys

MAX_LOG_BYTES = 64 * 1024 * 1024

# Classification is deliberately conservative; an unknown error remains unknown.
# In particular, the word "timeout" alone commonly appears in a valid plan.
CATEGORY_PATTERNS = {
    "permission_denied": r"\bpermission[_ ]?denied\b|\bpermission\s+['\"][^'\"]+['\"]\s+(?:denied|is required)\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*403\b",
    "authentication": r"\bunauthenticated\b|\binvalid credentials\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*401\b",
    "not_found": r"\bnot[_ ]?found\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*404\b",
    "invalid_argument": r"\binvalid[_ ]?argument\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*400\b",
    "rate_limit": r"\bresource[_ ]?exhausted\b|\brate[ -]limit(?:ed|ing)?\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*429\b",
    "service_perimeter": r"\bvpc[._ -]service[._ -]controls\b|\bservice perimeter\b",
    "state_lock": r"\berror acquiring the state lock\b|\bfailed to acquire (?:the )?state lock\b|\berror locking state\b",
    "timeout": r"\bcontext deadline exceeded\b|\bdeadline exceeded\b|\btimed out\b|\bi/o timeout\b",
}
PATTERNS = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in CATEGORY_PATTERNS.items()}

# Never copy arbitrary provider text into CI logs, even if it resembles a
# permission. Add a reviewed identifier here to make it eligible for output.
ALLOWED_PERMISSIONS = frozenset({
    "accesscontextmanager.accesspolicies.get",
    "billing.accounts.get",
    "billing.budgets.get",
    "cloudkms.cryptokeys.get",
    "compute.backendservices.get",
    "container.clusters.get",
    "iam.serviceaccounts.get",
    "logging.sinks.get",
    "monitoring.alertpolicies.get",
    "pubsub.subscriptions.get",
    "pubsub.subscriptions.getiampolicy",
    "pubsub.topics.get",
    "pubsub.topics.getiampolicy",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getiampolicy",
    "secretmanager.secrets.get",
    "secretmanager.secrets.getiampolicy",
    "serviceusage.services.list",
    "storage.buckets.get",
    "storage.buckets.getiampolicy",
})
PERMISSION_PATTERN = re.compile(
    r"\bpermission\s+['\"]([a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*){1,4})['\"]\s+(?:denied|is required)\b",
    re.IGNORECASE,
)

# Only recognize these implied provider families in Terraform's structured
# address or HCL block context. Never infer one from free-form diagnostic text,
# filenames, source code, values, or arbitrary provider-supplied metadata.
FAMILY = r"(?P<family>google|cloudflare|kubernetes|helm)"
RESOURCE_TYPE = rf"(?P<resource_type>{FAMILY}_[A-Za-z0-9_]+)"
IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_-]*"
INDEX = r'\[(?:[0-9]+|"(?:[^"\\\r\n]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*")\]'
ADDRESS_FAMILY = re.compile(
    rf"(?:module\.{IDENTIFIER}(?:{INDEX})?\.)*(?:data\.)?"
    rf"{RESOURCE_TYPE}\.{IDENTIFIER}(?:{INDEX})?"
)
BLOCK_FAMILY = re.compile(
    rf'(?:resource|data) "{RESOURCE_TYPE}" "{IDENTIFIER}"'
)
PROVIDER_FAMILY = re.compile(rf'provider "{FAMILY}"')


def structured_context(diag):
    # Metadata is optional and may be malformed. These matches stay private;
    # callers must reduce them to reviewed allowlist entries or fixed labels.
    snippet = diag.get("snippet")
    context = snippet.get("context") if isinstance(snippet, dict) else None
    matches = []
    for value, patterns in ((diag.get("address"), (ADDRESS_FAMILY,)),
                            (context, (BLOCK_FAMILY, PROVIDER_FAMILY))):
        if not isinstance(value, str) or len(value) > 4096:
            continue
        for pattern in patterns:
            match = pattern.fullmatch(value)
            if match:
                matches.append(match.groupdict())
    return matches


def provider_family(context):
    families = {match["family"] for match in context}
    return families.pop() if len(families) == 1 else "unknown"


def resource_type(context, allowed_types):
    kinds = {match["resource_type"] for match in context if "resource_type" in match}
    if len(kinds) == 1 and provider_family(context) != "unknown":
        kind = kinds.pop()
        if kind in allowed_types:
            return kind
    return "unknown"


def categories(text):
    return {name for name, pattern in PATTERNS.items() if pattern.search(text)}


def read_private(path):
    # Bound the read itself, including if a file grows after it is opened.
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_LOG_BYTES + 1)
    if len(data) > MAX_LOG_BYTES:
        raise ValueError("input too large")
    # Path/error details are never surfaced to the caller.
    return data.decode("utf-8", errors="replace")


def classify(json_log, stderr_log, exit_code):
    # Reuse the exact reviewed public-plan type allowlist, without invoking its
    # CLI. Load inside the caller's safe error boundary so a missing file cannot
    # expose its path through a traceback.
    allowed_types = frozenset(runpy.run_path(str(Path(__file__).with_name("public-plan-summary.py")))["TYPE_CATEGORY"])
    counts = collections.Counter()
    providers = collections.Counter()
    resources = collections.Counter()
    allowed = set()
    errors = malformed = unclassified = 0
    for line in json_log.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (ValueError, TypeError, RecursionError):
            malformed += 1
            continue
        if not isinstance(record, dict):
            malformed += 1
            continue
        if record.get("type") != "diagnostic":
            continue
        diag = record.get("diagnostic")
        if not isinstance(diag, dict) or not isinstance(diag.get("severity"), str):
            malformed += 1
            continue
        if diag["severity"].lower() != "error":
            continue
        summary, detail = diag.get("summary", ""), diag.get("detail", "")
        if not isinstance(summary, str) or not isinstance(detail, str):
            malformed += 1
            continue
        errors += 1
        context = structured_context(diag)
        providers[provider_family(context)] += 1
        resources[resource_type(context, allowed_types)] += 1
        text = summary + "\n" + detail
        found = categories(text)
        if not found:
            unclassified += 1
        counts.update(found)
        allowed.update(p.lower() for p in PERMISSION_PATTERN.findall(text) if p.lower() in ALLOWED_PERMISSIONS)

    # Unstructured stderr can contain warnings or provider chatter. Its fixed
    # labels are possible hints only and are suppressed for successful plans.
    has_stderr = bool(stderr_log.strip())
    stderr_hints = categories(stderr_log) if exit_code != 0 and has_stderr else set()
    return {
        "exit_code": exit_code,
        "diagnostic_errors": errors,
        "diagnostic_categories": dict(sorted(counts.items())),
        "diagnostic_provider_families": dict(sorted(providers.items())),
        "diagnostic_resource_types": dict(sorted(resources.items())),
        "allowlisted_permissions": sorted(allowed),
        "unclassified_errors": unclassified,
        "malformed_lines": malformed,
        "stderr_present": has_stderr,
        "stderr_hints": sorted(stderr_hints),
        "stderr_unclassified": exit_code != 0 and has_stderr and not stderr_hints,
        "diagnostics_missing": exit_code != 0 and errors == 0,
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error can echo an arbitrary argument value.
        self.exit(2, "Invalid Terraform diagnostic classifier arguments\n")


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("--json-log", required=True)
    parser.add_argument("--stderr-log", required=True)
    parser.add_argument("--exit-code", required=True, type=int)
    args = parser.parse_args()
    try:
        if not 0 <= args.exit_code <= 255:
            raise ValueError("invalid exit code")
        report = classify(read_private(args.json_log), read_private(args.stderr_log), args.exit_code)
    except (OSError, ValueError):
        print("Unable to classify Terraform diagnostics safely", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
