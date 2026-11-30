#!/usr/bin/env bash
# Run from the initialized Terraform root's source directory. Never publish
# state, plans, outputs or provider diagnostics, including initialization errors.
set -euo pipefail
umask 077
private_dir=$(mktemp -d "${RUNNER_TEMP:?RUNNER_TEMP must be set}/terraform-drift.XXXXXXXX")
trap 'rm -rf "$private_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ! terraform init -input=false -no-color > "$private_dir/init.log" 2>&1; then
  echo '::error::Terraform drift initialization failed; confidential diagnostics are not published'
  exit 1
fi
if ! terraform validate -no-color > "$private_dir/validate.log" 2>&1; then
  echo '::error::Terraform drift validation failed; confidential diagnostics are not published'
  exit 1
fi

set +e
terraform plan -refresh=true -detailed-exitcode -lock-timeout=5m -input=false -no-color \
  -out="$private_dir/drift.tfplan" > "$private_dir/plan.log" 2>&1
plan_rc=$?
set -e
case "$plan_rc" in
  0) echo 'Terraform drift check clean: no changes.' ;;
  2)
    echo '::error::Terraform drift detected; reconcile the full environment through reviewed infrastructure deployment'
    exit 2
    ;;
  *)
    echo '::error::Terraform drift plan failed; confidential diagnostics are not published'
    exit 1
    ;;
esac
