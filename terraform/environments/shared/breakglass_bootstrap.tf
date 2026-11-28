# Human maintenance only. Keep the explicit expiry identical in local and
# GitHub inputs; CI has no organization IAM writes and cannot grant these roles.
variable "breakglass_bootstrap_expires_at" {
  description = "Empty normally, or an explicit UTC second-resolution expiry no more than one hour after plan creation for authorized-human emergency-access bootstrap. Expired values remain valid for refresh, renewal and cleanup."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition = var.breakglass_bootstrap_expires_at == "" ? true : (
      can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.breakglass_bootstrap_expires_at)) &&
      try(timecmp(var.breakglass_bootstrap_expires_at, timeadd(plantimestamp(), "3600s")) <= 0, false)
    )
    error_message = "breakglass_bootstrap_expires_at must be empty or a valid UTC timestamp YYYY-MM-DDTHH:MM:SSZ no more than one hour after plan creation."
  }
}

locals {
  breakglass_bootstrap_roles = var.breakglass_bootstrap_expires_at == "" ? toset([]) : toset([
    "roles/iam.organizationRoleAdmin",
    "roles/logging.configWriter",
    "roles/iam.organizationRoleViewer",
  ])
}

resource "google_organization_iam_member" "breakglass_bootstrap" {
  for_each = local.breakglass_bootstrap_roles
  org_id   = var.org_id
  role     = each.value
  member   = "user:${var.human_operator_email}"

  # The read-only foundation deliberately survives write-role expiry. If an
  # apply stops after creating the custom role but before binding its observer,
  # a later full refresh must still be able to read that role and renew access.
  # All three memberships are removed during verified maintenance cleanup.
  dynamic "condition" {
    for_each = each.value == "roles/iam.organizationRoleViewer" ? [] : [var.breakglass_bootstrap_expires_at]
    content {
      title       = "breakglass-human-bootstrap"
      description = "Authorized-human maintenance; absolute expiry, then source-declared cleanup."
      expression  = "request.time < timestamp(${jsonencode(condition.value)})"
    }
  }
}
