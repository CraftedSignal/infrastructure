#!/usr/bin/env bash
set -euo pipefail

: "${PROJECT_ID:?Set PROJECT_ID to the production Google Cloud project ID}"
WAF_POLICY="${WAF_POLICY:-craftedsignal-waf-prod}"

describe_rule() {
  local priority="$1"
  gcloud compute security-policies rules describe "${priority}" \
    --security-policy="${WAF_POLICY}" \
    --project="${PROJECT_ID}" \
    --format=json
}

rule_field() {
  local expression="$1"
  jq -er "if type == \"array\" then .[0] else . end | ${expression}"
}

# The current Terraform model consolidates all public notifier WAF checks at
# priority 3100. Verify that replacement is live before removing any older
# split rules so an interrupted migration can never reduce edge coverage.
consolidated_rule="$(describe_rule 3100)"
consolidated_description="$(rule_field '.description' <<<"${consolidated_rule}")"
consolidated_expression="$(rule_field '.match.expr.expression' <<<"${consolidated_rule}")"
if [[ "${consolidated_description}" != "Notifier OWASP public request attacks" ||
      "${consolidated_expression}" != *"sqli-v422-stable"* ||
      "${consolidated_expression}" != *"xss-v422-stable"* ||
      "${consolidated_expression}" != *"lfi-v422-stable"* ||
      "${consolidated_expression}" != *"rce-v422-stable"* ]]; then
  echo "Rule 3100 is not the complete notifier WAF replacement; refusing duplicate cleanup." >&2
  exit 1
fi

remove_duplicate() {
  local priority="$1"
  local expected_description="$2"
  local expected_ruleset="$3"
  local rule_json

  if ! rule_json="$(describe_rule "${priority}" 2>/dev/null)"; then
    return 0
  fi

  local description expression
  description="$(rule_field '.description' <<<"${rule_json}")"
  expression="$(rule_field '.match.expr.expression' <<<"${rule_json}")"
  if [[ "${description}" != "${expected_description}" || "${expression}" != *"${expected_ruleset}"* ]]; then
    echo "Rule ${priority} is not the expected superseded notifier rule; refusing to delete it." >&2
    exit 1
  fi

  gcloud compute security-policies rules delete "${priority}" \
    --security-policy="${WAF_POLICY}" \
    --project="${PROJECT_ID}" \
    --quiet
}

remove_duplicate 3110 "Notifier OWASP file inclusion and remote code execution" "lfi-v422-stable"
remove_duplicate 3120 "Notifier OWASP local file inclusion" "lfi-v422-stable"
remove_duplicate 3130 "Notifier OWASP remote code execution" "rce-v422-stable"
