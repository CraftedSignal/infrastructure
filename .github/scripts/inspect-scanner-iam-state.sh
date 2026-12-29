#!/usr/bin/env bash
# Read fresh backend state privately; emit only a checked receipt or fixed status.
set +x
set -euo pipefail
umask 077
if [[ $# != 1 || ( "$1" != shared && "$1" != prod ) || -z "${RUNNER_TEMP:-}" || -z "${GITHUB_WORKSPACE:-}" ]]; then
  echo '::error::Invalid private ownership inspection inputs'
  exit 1
fi
scope="$1"
state="$RUNNER_TEMP/scanner-handoff-${scope}-after.tfstate"
state_json="$RUNNER_TEMP/scanner-handoff-${scope}-after.json"
log="$RUNNER_TEMP/scanner-handoff-${scope}-state.log"
if ! terraform state pull > "$state" 2> "$log" || ! terraform show -json "$state" > "$state_json" 2> "$log"; then
  echo '::error::Unable to inspect fresh ownership privately; stop for state review'
  exit 1
fi
if [[ "$scope" == shared ]]; then
  python3 "$GITHUB_WORKSPACE/tools/runtime-security/iam_handoff.py" receipt "$state_json"
else
  python3 "$GITHUB_WORKSPACE/tools/runtime-security/iam_handoff.py" production-complete "$state_json" "$RUNNER_TEMP/scanner-iam-shared-receipt.json"
fi
