#!/usr/bin/env bash
# Run from the initialized root. Only the fixed diagnostic classifier may
# publish a failure summary; raw apply messages can contain state and outputs.
set +x
set -euo pipefail
umask 077

if [[ $# != 1 || ( "$1" != shared && "$1" != prod ) || -z "${RUNNER_TEMP:-}" || -z "${GITHUB_WORKSPACE:-}" || ! -f "${TF_PLAN_FILE:-}" || "$TF_PLAN_FILE" != /* ]]; then
  echo '::error::Invalid confidential Terraform apply inputs'
  exit 1
fi
scope="$1"
json_log=''
stderr_log=''
cleanup() {
  local original_status=$?
  trap - EXIT
  rm -f -- "$json_log" "$stderr_log" >/dev/null 2>&1 || true
  exit "$original_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

if ! json_log=$(mktemp "$RUNNER_TEMP/${scope}-apply-json.XXXXXXXX" 2>/dev/null) ||
   ! stderr_log=$(mktemp "$RUNNER_TEMP/${scope}-apply-stderr.XXXXXXXX" 2>/dev/null); then
  echo '::error::Unable to create private Terraform apply logs'
  exit 1
fi
apply_rc=0
terraform apply -json -auto-approve -input=false -lock-timeout=5m "$TF_PLAN_FILE" > "$json_log" 2> "$stderr_log" || apply_rc=$?
if [[ "$apply_rc" != 0 ]]; then
  echo '::error::Terraform apply failed; confidential provider diagnostics are not published'
  # Buffer classifier stdout until it succeeds. A failing classifier must not
  # publish partial output or its stderr, and cannot replace Terraform's status.
  if report=$(python3 "$GITHUB_WORKSPACE/.github/scripts/classify-terraform-plan.py" \
      --json-log "$json_log" --stderr-log "$stderr_log" --exit-code "$apply_rc" 2>/dev/null); then
    printf '%s\n' "$report"
  else
    echo '::warning::Terraform diagnostic classification unavailable'
  fi
fi
exit "$apply_rc"
