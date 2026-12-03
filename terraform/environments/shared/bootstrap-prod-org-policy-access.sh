#!/usr/bin/env bash
set -euo pipefail

: "${ORG_ID:?Set ORG_ID to the numeric Google Cloud organization ID}"
PROD_PROJECT_ID="${PROD_PROJECT_ID:-craftedsignal-prod}"

tag_key_short_name="org-policy-scope"
tag_value_short_name="prod"
tag_key_namespaced="${ORG_ID}/${tag_key_short_name}"
tag_value_namespaced="${tag_key_namespaced}/${tag_value_short_name}"
prod_service_account="sa-terraform-prod@${PROD_PROJECT_ID}.iam.gserviceaccount.com"

# Organization IAM is a root-of-trust bootstrap operation: the production
# Terraform identity cannot safely grant this role to itself. Run this script
# with a human/bootstrap identity that has Organization Administrator, Tag
# Administrator, and Tag User permissions.
if ! gcloud resource-manager tags keys describe "${tag_key_namespaced}" --format='value(name)' >/dev/null 2>&1; then
  gcloud resource-manager tags keys create "${tag_key_short_name}" \
    --parent="organizations/${ORG_ID}" \
    --description="Scopes delegated Organization Policy administration"
fi

if ! gcloud resource-manager tags values describe "${tag_value_namespaced}" --format='value(name)' >/dev/null 2>&1; then
  gcloud resource-manager tags values create "${tag_value_short_name}" \
    --parent="${tag_key_namespaced}" \
    --description="Production project Organization Policy scope"
fi

tag_value_name="$(gcloud resource-manager tags values describe "${tag_value_namespaced}" --format='value(name)')"
project_number="$(gcloud projects describe "${PROD_PROJECT_ID}" --format='value(projectNumber)')"
project_resource="//cloudresourcemanager.googleapis.com/projects/${project_number}"

if ! gcloud resource-manager tags bindings list \
  --parent="${project_resource}" \
  --filter="tagValue=${tag_value_name}" \
  --format='value(name)' | grep -q .; then
  gcloud resource-manager tags bindings create \
    --parent="${project_resource}" \
    --tag-value="${tag_value_namespaced}"
fi

gcloud organizations add-iam-policy-binding "${ORG_ID}" \
  --member="serviceAccount:${prod_service_account}" \
  --role="roles/orgpolicy.policyAdmin" \
  --condition="^:^title=prod_project_org_policy_only:expression=resource.matchTag('${tag_key_namespaced}', '${tag_value_short_name}'):description=Limit Organization Policy administration to resources tagged as production"

printf 'Bootstrapped tag-scoped Organization Policy access for %s.\n' "${prod_service_account}"
