#!/usr/bin/env bash
# The old state bucket's recovery policy remains in GCS. Detach only the
# shared-root IAM resources after its state has been copied to the new bucket.
set -euo pipefail
umask 077

address_file=$(mktemp "${RUNNER_TEMP:?RUNNER_TEMP must be set}/legacy-state-addresses.XXXXXXXX")
diagnostic_file=$(mktemp "${RUNNER_TEMP}/legacy-state-diagnostics.XXXXXXXX")
trap 'rm -f "$address_file" "$diagnostic_file"' EXIT

if ! terraform state list -no-color > "$address_file" 2> "$diagnostic_file"; then
  echo '::error::Could not list migrated shared Terraform state addresses'
  exit 1
fi

legacy_addresses=()
while IFS= read -r address; do
  case "$address" in
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyBucketOwner"]'|\
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyBucketReader"]'|\
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyObjectOwner"]'|\
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyObjectReader"]')
      legacy_addresses+=("$address")
      ;;
  esac
done < "$address_file"

if [ "${#legacy_addresses[@]}" -gt 0 ]; then
  if ! terraform state rm -lock-timeout=5m "${legacy_addresses[@]}" > "$diagnostic_file" 2>&1; then
    echo '::error::Could not detach legacy state IAM resources; confidential diagnostics are not published'
    exit 1
  fi
fi