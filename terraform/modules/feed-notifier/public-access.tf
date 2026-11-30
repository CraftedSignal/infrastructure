# Public access workaround for org policy `iam.allowedPolicyMemberDomains`.
#
# Cloud Run services behind a public LB need an `allUsers` invoker
# binding (the LB serverless NEG calls Cloud Run with Google's internal
# proxy identity, which is not addressable by IAM — `allUsers` is the
# only practical principal). Our org enforces a customer-domain-only
# member-domains policy that blocks it.
#
# The fix without weakening the org-wide rule is to grant a
# tag-conditioned exception: any resource carrying
# `<project>/public_access=true` may take members from any domain. We
# create that tag, bind it to this Cloud Run service only, and add a
# rule on the project-level org policy that allows-all under that tag.
# Created when var.public_invocation is true.
#
# These resources were initially provisioned out-of-band via gcloud to
# unblock the launch; the import blocks below adopt them on first apply.

locals {
  enable_public_access = var.public_invocation
}

resource "google_tags_tag_key" "public_access" {
  count       = local.enable_public_access ? 1 : 0
  parent      = "projects/${var.project_id}"
  short_name  = "public_access"
  description = "Allow allUsers IAM bindings on tagged resources (org policy exception)."
}

resource "google_tags_tag_value" "public_access_true" {
  count       = local.enable_public_access ? 1 : 0
  parent      = "tagKeys/${google_tags_tag_key.public_access[0].name}"
  short_name  = "true"
  description = "Yes — this resource is intentionally exposed to allUsers."
}

resource "google_tags_tag_binding" "notifier_public" {
  count     = local.enable_public_access ? 1 : 0
  parent    = "//run.googleapis.com/projects/${var.project_id}/locations/${var.region}/services/${google_cloud_run_v2_service.notifier.name}"
  tag_value = "tagValues/${google_tags_tag_value.public_access_true[0].name}"
}

# Org policy with a tag-conditioned allow-all rule. Keeps the original
# customer-domain restriction intact for everything not explicitly
# tagged. The tag-key short name in the CEL expression is hardcoded to
# match google_tags_tag_key.public_access; the tag-key/value IDs aren't
# known at plan time, so we use the short-name form documented in
# https://cloud.google.com/resource-manager/docs/organization-policy/tags-organization-policy
resource "google_org_policy_policy" "allowed_member_domains_with_public_exception" {
  count  = local.enable_public_access ? 1 : 0
  name   = "projects/${var.project_id}/policies/iam.allowedPolicyMemberDomains"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      allow_all = "TRUE"
      condition {
        title       = "Public Cloud Run via WAF"
        description = "Allow allUsers/allAuthenticatedUsers for resources tagged public_access=true."
        expression  = "resource.matchTag('${var.project_id}/public_access', 'true')"
      }
    }
    rules {
      values {
        allowed_values = ["C01hqdqol"]
      }
    }
  }

  depends_on = [google_tags_tag_value.public_access_true]
}

# These resources were created out-of-band via gcloud during launch;
# adopt them into state once before the next plan/apply:
#
#   terraform import 'module.feed_notifier.google_tags_tag_key.public_access[0]'              tagKeys/281475854588018
#   terraform import 'module.feed_notifier.google_tags_tag_value.public_access_true[0]'       tagValues/281483747547017
#   terraform import 'module.feed_notifier.google_tags_tag_binding.notifier_public[0]'        'tagBindings/%2F%2Frun.googleapis.com%2Fprojects%2F589210153874%2Flocations%2Feurope-west1%2Fservices%2Ffeed-notifier-prod/tagValues/281483747547017'
#   terraform import 'module.feed_notifier.google_org_policy_policy.allowed_member_domains_with_public_exception[0]' projects/craftedsignal-prod/policies/iam.allowedPolicyMemberDomains
