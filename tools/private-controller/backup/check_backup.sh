#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${PROJECT_ID:?PROJECT_ID required}" "${CHECKER_PATH:?CHECKER_PATH required}" "${RUNNER_TEMP:?RUNNER_TEMP required}"
temp_dir=$(mktemp -d "$RUNNER_TEMP/cloudsql-backup.XXXXXXXX")
trap 'rm -rf -- "$temp_dir"' EXIT

if ! gcloud sql backups list \
    --instance=craftedsignal-prod --project="$PROJECT_ID" --format=json \
    > "$temp_dir/runs.json" 2> "$temp_dir/query.log"; then
  result='{"status":"check_error","reason":"backup_runs_query_failed"}'
else
  result=$(python3 "$CHECKER_PATH" --max-age-hours 36 < "$temp_dir/runs.json")
fi
status=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])' <<< "$result")
severity=INFO
if [ "$status" != healthy ]; then severity=ERROR; fi
if ! gcloud logging write cloudsql-backup-recency "$result" \
    --payload-type=json --severity="$severity" --project="$PROJECT_ID"; then
  echo '::error::Could not publish the Cloud SQL backup freshness check to Cloud Logging'
  exit 1
fi
if [ "$status" != healthy ]; then
  echo '::error::No successful automated Cloud SQL backup within 36 hours, or BackupRuns could not be checked'
  exit 1
fi
echo 'The most recent successful automated Cloud SQL backup is within the 36-hour freshness window.'
