#!/usr/bin/env bash
# Validate one root without accessing a remote backend or local cloud credentials.
set -euo pipefail

if [[ "$#" -ne 1 || ( "$1" != shared && "$1" != prod ) ]]; then
  echo "Usage: $0 shared|prod" >&2
  echo "For live Terraform plans and applies, use Actions > Deploy Infrastructure." >&2
  exit 2
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
tf_root="$repo_root/terraform/environments/$1"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/terraform-offline-check.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/home" "$scratch/data"

# An empty environment prevents inherited Terraform flags, user ADC and cloud
# credential variables from changing this backend-disabled validation. Providers
# and modules may still be downloaded; Terraform state is not read.
clean_env=(env -i "PATH=$PATH" "HOME=$scratch/home" "TF_DATA_DIR=$scratch/data" \
  TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1)
"${clean_env[@]}" terraform -chdir="$tf_root" init -backend=false -input=false -lockfile=readonly
"${clean_env[@]}" terraform -chdir="$tf_root" validate -no-color
