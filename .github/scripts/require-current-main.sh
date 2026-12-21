#!/usr/bin/env bash
set -euo pipefail

# A queued or re-run workflow retains its original SHA even if main advances.
# Fail closed when GitHub cannot confirm the current main commit.
if [[ -n "${EXPECTED_REVISION:-}" ]] && {
  [[ ! "$EXPECTED_REVISION" =~ ^[0-9a-f]{40}$ ]] || [[ "$EXPECTED_REVISION" != "${GITHUB_SHA:-}" ]];
}; then
  echo '::error::This dispatch does not match the validated source commit'
  exit 1
fi
if [[ ! "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ || -z "${GITHUB_REPOSITORY:-}" || -z "${GH_TOKEN:-}" ]]; then
  echo '::error::Cannot verify the current main commit'
  exit 1
fi
if ! current_main="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/heads/main" --jq '.object.sha' 2>/dev/null)"; then
  echo '::error::Cannot verify the current main commit'
  exit 1
fi
if [[ ! "$current_main" =~ ^[0-9a-f]{40}$ || "$current_main" != "$GITHUB_SHA" ]]; then
  echo '::error::This run is not for the current main commit'
  exit 1
fi
