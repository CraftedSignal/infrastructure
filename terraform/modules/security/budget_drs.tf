# Root-of-trust bootstrap owns the custom constraint and the exact topic tag.
# CI owns only these project policies; it receives no tag/constraint authority.
variable "budget_publisher_drs" {
  description = "Verified production budget tag IDs. Null leaves legacy DRS unchanged. Guard migration evidence authorizes only the legacy override; separate publisher evidence must verify that later override after its own 15-minute propagation."
  type = object({
    tag_key_id   = string
    tag_value_id = string
    migration_evidence = optional(object({
      enforced_at = string
      verified_at = string
      sha256      = string
    }))
    publisher_evidence = optional(object({
      enforced_at = string
      verified_at = string
      sha256      = string
    }))
  })
  default = null

  validation {
    condition = var.budget_publisher_drs == null ? true : alltrue([
      var.environment == "prod",
      var.allowed_policy_member_domains == tolist(["C01hqdqol"]),
      can(regex("^tagKeys/[0-9]+$", var.budget_publisher_drs.tag_key_id)),
      can(regex("^tagValues/[0-9]+$", var.budget_publisher_drs.tag_value_id)),
    ])
    error_message = "Budget DRS is limited to the verified production customer and immutable tag key/value IDs."
  }
  validation {
    condition = var.budget_publisher_drs == null ? true : (
      var.budget_publisher_drs.migration_evidence == null ? true : (
        can(timecmp(var.budget_publisher_drs.migration_evidence.verified_at, timeadd(var.budget_publisher_drs.migration_evidence.enforced_at, local.budget_drs_propagation_interval))) ? alltrue([
          timecmp(var.budget_publisher_drs.migration_evidence.verified_at, timeadd(var.budget_publisher_drs.migration_evidence.enforced_at, local.budget_drs_propagation_interval)) >= 0,
          can(regex(local.budget_drs_evidence_sha256_pattern, var.budget_publisher_drs.migration_evidence.sha256)),
        ]) : false
      )
    )
    error_message = "Migration requires a SHA256-bound native guard verification recorded at least 15 minutes after enforcement."
  }
  validation {
    condition = var.budget_publisher_drs == null ? true : (
      var.budget_publisher_drs.publisher_evidence == null ? true : (
        var.budget_publisher_drs.migration_evidence == null ? false : (
          can(timecmp(var.budget_publisher_drs.publisher_evidence.verified_at, timeadd(var.budget_publisher_drs.publisher_evidence.enforced_at, local.budget_drs_propagation_interval))) && can(timecmp(var.budget_publisher_drs.publisher_evidence.enforced_at, var.budget_publisher_drs.migration_evidence.verified_at)) ? alltrue([
            timecmp(var.budget_publisher_drs.publisher_evidence.enforced_at, var.budget_publisher_drs.migration_evidence.verified_at) > 0,
            timecmp(var.budget_publisher_drs.publisher_evidence.verified_at, timeadd(var.budget_publisher_drs.publisher_evidence.enforced_at, local.budget_drs_propagation_interval)) >= 0,
            can(regex(local.budget_drs_evidence_sha256_pattern, var.budget_publisher_drs.publisher_evidence.sha256)),
            var.budget_publisher_drs.publisher_evidence.sha256 != var.budget_publisher_drs.migration_evidence.sha256,
          ]) : false
        )
      )
    )
    error_message = "Publisher readiness requires a distinct SHA256-bound verification at least 15 minutes after the later legacy override, following guard verification."
  }
}

locals {
  budget_drs_propagation_interval    = "15m"
  budget_drs_evidence_sha256_pattern = "^[a-f0-9]{64}$"
  budget_drs_enabled                 = var.budget_publisher_drs != null
  budget_drs_migrated                = local.budget_drs_enabled ? var.budget_publisher_drs.migration_evidence != null : false
  budget_publisher_verified          = local.budget_drs_migrated ? var.budget_publisher_drs.publisher_evidence != null : false
  budget_publisher_custom_constraint = jsondecode(file("${path.module}/policies/budget-publisher-custom-constraint.json"))
  budget_publisher_constraint_name   = split("/", local.budget_publisher_custom_constraint.name)[3]
  # Native organizations.describe binds this organization to customer C01hqdqol.
  budget_publisher_principal_set = "//cloudresourcemanager.googleapis.com/organizations/${split("/", local.budget_publisher_custom_constraint.name)[1]}"
}

resource "google_org_policy_policy" "budget_publisher_guard" {
  count  = local.budget_drs_enabled ? 1 : 0
  name   = "projects/${var.project_id}/policies/${local.budget_publisher_constraint_name}"
  parent = "projects/${var.project_id}"
  spec {
    rules { enforce = "TRUE" }
  }
  lifecycle { prevent_destroy = true }
}

resource "google_org_policy_policy" "budget_allowed_members" {
  count  = local.budget_drs_enabled ? 1 : 0
  name   = "projects/${var.project_id}/policies/iam.managed.allowedPolicyMembers"
  parent = "projects/${var.project_id}"
  spec {
    rules {
      condition {
        title      = "exact_budget_topic_exception"
        expression = "resource.matchTagId('${var.budget_publisher_drs.tag_key_id}', '${var.budget_publisher_drs.tag_value_id}')"
      }
      enforce = "FALSE"
    }
    rules {
      enforce    = "TRUE"
      parameters = jsonencode({ allowedPrincipalSets = [local.budget_publisher_principal_set] })
    }
  }
  # A null toggle must not remove guards while the legacy override is active.
  lifecycle { prevent_destroy = true }
  # Install the compensating member+role guard before the tagged exemption.
  depends_on = [google_org_policy_policy.budget_publisher_guard]
}

output "budget_publisher_ready" {
  description = "Normal budget publisher may proceed only after the later legacy override has its separate propagated verification."
  value       = !local.budget_drs_enabled || local.budget_publisher_verified
  depends_on  = [google_org_policy_policy.allowed_policy_member_domains]
}

output "budget_publisher_custom_constraint" {
  description = "Source-owned exact custom constraint for the existing operator bootstrap path; CI does not create it."
  value       = local.budget_drs_enabled ? local.budget_publisher_custom_constraint : null
}
