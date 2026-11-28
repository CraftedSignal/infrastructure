#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
validation_file=$(mktemp)
trap 'rm -f "$validation_file"' EXIT

terraform -chdir="$repo_root/terraform/environments/prod" validate -json >"$validation_file"

ruby - "$validation_file" <<'RUBY'
require "json"

validation = JSON.parse(File.read(ARGV.fetch(0)))
deprecated_iap = validation.fetch("diagnostics", []).select do |diagnostic|
  diagnostic.fetch("severity", "") == "warning" &&
    [diagnostic.fetch("summary", ""), diagnostic.fetch("detail", "")]
      .join("\n")
      .match?(/google_iap_(?:brand|client)|IAP OAuth Admin API/i)
end

unless deprecated_iap.empty?
  abort deprecated_iap.map { |diagnostic| diagnostic.fetch("summary", "Deprecated IAP OAuth resource") }.join("\n")
end
RUBY
