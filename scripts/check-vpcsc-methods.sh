#!/usr/bin/env bash
# Structural guard: every VPC-SC method selector in a Terraform file must be a
# name the API accepts, per `gcloud access-context-manager supported-services
# describe <service>` (supportedMethods[].method / .permission). Services that
# list no supportedMethods accept only "*".
#
# Usage: scripts/check-vpcsc-methods.sh [file.tf ...]
#        scripts/check-vpcsc-methods.sh --self-test
# Requires an authenticated gcloud. Exits non-zero on any invalid selector.
set -euo pipefail

DEFAULT_FILE="$(cd "$(dirname "$0")/.." && pwd)/terraform/environments/shared/vpc_service_controls.tf"

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  sed 's/"ConfigServiceV2.GetBucket"/"google.logging.v2.ConfigServiceV2.GetBucket"/' \
    "$DEFAULT_FILE" > "$tmp/bad.tf"
  if cmp -s "$DEFAULT_FILE" "$tmp/bad.tf"; then
    echo "self-test: could not inject bad selector (fixture drifted); update self-test" >&2
    exit 2
  fi
  if "$0" "$tmp/bad.tf" >"$tmp/out.txt" 2>&1; then
    echo "self-test FAILED: bad selector was accepted" >&2
    cat "$tmp/out.txt" >&2
    exit 1
  fi
  grep -q 'google.logging.v2.ConfigServiceV2.GetBucket' "$tmp/out.txt" || { echo "self-test FAILED: no suggestion in output" >&2; cat "$tmp/out.txt" >&2; exit 1; }
  echo "self-test OK: bad selector rejected"
  exit 0
fi

if [ "$#" -eq 0 ]; then set -- "$DEFAULT_FILE"; fi

exec python3 -I - "$@" <<'PY'
import json
import re
import subprocess
import sys

SERVICE_RE = r'"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.googleapis\.com)"'


def strip_comments(text):
    out = []
    for line in text.splitlines():
        res, in_str = [], False
        i = 0
        while i < len(line):
            c = line[i]
            if c == '"':
                in_str = not in_str
            elif not in_str and (c == "#" or line.startswith("//", i)):
                break
            res.append(c)
            i += 1
        out.append("".join(res))
    return "\n".join(out)


def extract(path):
    text = strip_comments(open(path).read())
    pairs = []  # (service, method, line)

    def line_of(pos):
        return text.count("\n", 0, pos) + 1

    # Form 1: "svc.googleapis.com" = ["a", "b"]  (locals maps)
    for m in re.finditer(SERVICE_RE + r"\s*=\s*\[(.*?)\]", text, re.S):
        base = m.start(2)
        for s in re.finditer(r'"([^"]*)"', m.group(2)):
            pairs.append((m.group(1), s.group(1), line_of(base + s.start())))

    # Form 2: service_name = "svc" ... method_selectors { method|permission = "x" }
    last_service = None
    for m in re.finditer(
        r'service_name\s*=\s*' + SERVICE_RE + r'|\b(?:method|permission)\s*=\s*"([^"]*)"', text
    ):
        if m.group(1):
            last_service = m.group(1)
        elif last_service:
            pairs.append((last_service, m.group(2), line_of(m.start())))
    return pairs


_cache = {}


def supported(service):
    if service not in _cache:
        r = subprocess.run(
            ["gcloud", "access-context-manager", "supported-services", "describe",
             service, "--format=json"],
            capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"ERROR: gcloud describe {service} failed:\n{r.stderr.strip()}")
        d = json.loads(r.stdout)
        names = set()
        for e in d.get("supportedMethods", []) or []:
            for k in ("method", "permission"):
                if e.get(k):
                    names.add(e[k])
        _cache[service] = names
    return _cache[service]


bad = []
total = 0
for path in sys.argv[1:]:
    for service, method, line in extract(path):
        total += 1
        names = supported(service)
        if method == "*":
            if names:
                # '*' is accepted by the API for any service; fine.
                pass
            continue
        if method in names:
            continue
        if not names:
            hint = f"{service} lists no supportedMethods; only \"*\" is accepted"
        else:
            tail = [n for n in names if method.endswith("." + n) or n.endswith("." + method)
                    or n.split("/")[-1] == method.split("/")[-1]]
            hint = ("did you mean: " + ", ".join(f'"{t}"' for t in sorted(tail))) if tail \
                else "no similar supported name"
        bad.append(f"{path}:{line}: {service}: invalid selector \"{method}\" ({hint})")

if bad:
    print("VPC-SC method selector check FAILED. Names must exactly match "
          "supportedMethods[].method/.permission from\n"
          "  gcloud access-context-manager supported-services describe <service>\n",
          file=sys.stderr)
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
print(f"VPC-SC method selector check OK ({total} selectors)")
PY
