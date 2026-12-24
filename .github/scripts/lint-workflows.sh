#!/usr/bin/env bash
set -euo pipefail

# GitHub supports queue:max; pinned actionlint 1.7.12 predates that one key.
# infrastructure_release_workflow_test.rb validates every queue and cancel mode.
if (( $# == 0 )); then
  set -- actionlint
fi
"$@" -color -ignore 'unexpected key "queue" for "concurrency" section'
