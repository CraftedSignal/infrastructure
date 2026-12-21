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
STRING_RE = r'"(?:\\.|[^"\\])*"'


def strip_comments(text):
    # Keep offsets/line numbers stable and ignore comment markers inside strings.
    return re.sub(STRING_RE + r'|#[^\n]*|//[^\n]*|/\*.*?\*/',
                  lambda m: m.group() if m.group().startswith('"') else
                  re.sub(r'[^\n]', ' ', m.group()), text, flags=re.S)


def closing_delimiter(masked, start):
    stack = []
    for pos in range(start, len(masked)):
        char = masked[pos]
        if char in "{[(":
            stack.append(char)
        elif char in "}])":
            if not stack or "{[(".index(stack.pop()) != "}])".index(char):
                raise ValueError("unbalanced Terraform expression")
            if not stack:
                return pos + 1
    raise ValueError("unterminated Terraform expression")


def local_definitions(text, masked):
    definitions = {}
    for block in re.finditer(r'\blocals\s*\{', masked):
        start = block.end()
        end = closing_delimiter(masked, start - 1) - 1
        assignments, depth = [], 0
        for token in re.finditer(r'[A-Za-z_][A-Za-z0-9_-]*\s*=|[{}\[\]()]', masked[start:end]):
            value = token.group()
            if value.endswith("=") and depth == 0:
                assignments.append((value[:-1].strip(), start + token.start(), start + token.end()))
            elif value in "{[(":
                depth += 1
            elif value in "}])":
                depth -= 1
        for index, (name, _, value_start) in enumerate(assignments):
            value_end = assignments[index + 1][1] if index + 1 < len(assignments) else end
            definitions.setdefault(name, []).append((text[value_start:value_end].strip(), value_start))
    return definitions


def literal_methods(expression, context):
    # Terraform permits a trailing comma in an otherwise JSON-compatible tuple.
    try:
        values = json.loads(re.sub(r',\s*\]$', ']', expression))
    except ValueError:
        raise ValueError(f"{context}: expected a literal list of method strings") from None
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError(f"{context}: expected a literal list of method strings")
    return values


def extract(path):
    text = strip_comments(open(path).read())
    masked = re.sub(STRING_RE, lambda m: re.sub(r'[^\n]', ' ', m.group()), text)
    definitions = local_definitions(text, masked)
    pairs = []  # (service, method, line)

    def line_of(pos):
        return text.count("\n", 0, pos) + 1

    # Form 1: service maps with literal tuples or same-file literal local lists.
    # Unknown expressions must fail closed instead of silently omitting selectors.
    for m in re.finditer(SERVICE_RE + r"\s*=\s*", text):
        start = m.end()
        context = f"{path}:{line_of(start)}: {m.group(1)}"
        if text[start:start + 1] == "[":
            end = closing_delimiter(masked, start)
            methods = literal_methods(text[start:end], context)
        else:
            reference = re.match(r'local\.([A-Za-z_][A-Za-z0-9_-]*)\b', text[start:])
            if not reference:
                raise ValueError(f"{context}: expected a literal list or local reference")
            name = reference.group(1)
            end = start + reference.end()
            context += f" local.{name}"
            matches = definitions.get(name, [])
            if len(matches) != 1:
                raise ValueError(f"{context}: expected exactly one same-file local definition")
            expression, _ = matches[0]
            methods = literal_methods(expression, context)
        if not re.match(r'[ \t]*(?:[,}\n]|$)', text[end:]):
            raise ValueError(f"{context}: unsupported method-list expression")
        pairs.extend((m.group(1), method, line_of(start)) for method in methods)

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
    try:
        pairs = extract(path)
    except ValueError as error:
        sys.exit(f"ERROR: {error}")
    for service, method, line in pairs:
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
