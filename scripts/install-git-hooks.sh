#!/usr/bin/env bash
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
if ! command -v trufflehog >/dev/null 2>&1; then
  echo 'Install TruffleHog first (on macOS: brew install trufflehog).' >&2
  exit 1
fi
if [ -n "$(git config --get core.hooksPath || true)" ]; then
  echo 'A custom core.hooksPath is configured; integrate .githooks/pre-push with it instead of replacing it.' >&2
  exit 1
fi
hooks_dir="$(git rev-parse --path-format=absolute --git-path hooks)"
mkdir -p "$hooks_dir"

for target in "$hooks_dir/pre-push" "$hooks_dir/craftedsignal-scan-secrets"; do
  if [ -L "$target" ] || { [ -e "$target" ] && [[ "$(sed -n '2p' "$target")" != '# CraftedSignal TruffleHog '* ]]; }; then
    echo 'An existing hook or scanner would be replaced; leaving it untouched.' >&2
    exit 1
  fi
done
# Keep installed copies in Git metadata so branch switches and linked worktrees
# cannot silently disable the guard by omitting the versioned source files.
install -m 0755 "$root/scripts/scan-secrets.sh" "$hooks_dir/craftedsignal-scan-secrets"
install -m 0755 "$root/.githooks/pre-push" "$hooks_dir/pre-push"
echo 'Installed the TruffleHog pre-push guard for this clone and its linked worktrees.'
