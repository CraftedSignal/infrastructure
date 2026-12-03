# Human production access migration, stage 1: retain the existing Owner until
# separately authenticated automation recovery has been demonstrated.
# See docs/human-production-access.md BEFORE the first production apply:
# import the existing Owner with human_owner_migration_adopt=true, prove PAM,
# then return to false and let Terraform destroy that imported membership.
variable "human_owner_migration_adopt" {
  description = "Temporary migration stage only: adopt/import the existing human Owner before removing it through Terraform. Never leave enabled after the PAM recovery drill."
  type        = bool
  default     = true
}

locals {
  human_production_operator = "user:${var.human_operator_email}"
  human_daily_read_roles = toset([
    "roles/browser",
    "roles/iam.securityReviewer",
    "roles/container.viewer",
    "roles/compute.viewer",
    "roles/cloudsql.viewer",
    "roles/run.viewer",
    "roles/logging.viewer",
    "roles/monitoring.viewer",
    "roles/serviceusage.serviceUsageViewer",
    "roles/privilegedaccessmanager.viewer",
  ])
  # A grant activates one duty, rather than all production administration.
  # IAM recovery can change policies and retain access past expiry: inspect
  # its audit events and reconcile Terraform after every activation.
  human_emergency_roles = {
    iam-recovery = ["roles/resourcemanager.projectIamAdmin", "roles/privilegedaccessmanager.admin"]
    gke          = ["roles/container.admin"]
    cloudsql     = ["roles/cloudsql.admin"]
    network      = ["roles/compute.networkAdmin", "roles/compute.securityAdmin"]
    runtime      = ["roles/run.admin", "roles/iam.serviceAccountUser"]
    secrets      = ["roles/secretmanager.admin"]
    kms          = ["roles/cloudkms.admin"]
  }
}

resource "google_project_service" "human_pam" {
  project            = var.project_id
  service            = "privilegedaccessmanager.googleapis.com"
  disable_on_destroy = false
}

# PAM uses ONLY the organization-level service identity, including when the
# entitlement is project-scoped. Bootstrap it using PAM's Set up PAM flow;
# do not create a project service identity for this service.
resource "google_project_iam_member" "human_pam_service_agent" {
  project = var.project_id
  role    = "roles/privilegedaccessmanager.serviceAgent"
  member  = "serviceAccount:service-org-${data.google_project.current.org_id}@gcp-sa-pam.iam.gserviceaccount.com"

  lifecycle {
    precondition {
      condition     = can(regex("^[0-9]+$", data.google_project.current.org_id))
      error_message = "Production PAM requires a project in a Google Cloud organization and that organization's bootstrapped PAM service agent."
    }
  }
  depends_on = [google_project_service.human_pam]
}

resource "google_project_iam_member" "human_read" {
  for_each = local.human_daily_read_roles
  project  = var.project_id
  role     = each.value
  member   = local.human_production_operator
}

# Existing automation retains entitlement CRUD independently of human grants.
# Its separately managed Project IAM Admin/custom provisioner rights supply
# the accompanying project policy permissions; no human PAM admin is standing.
resource "google_project_iam_member" "human_pam_terraform_admin" {
  project = var.project_id
  role    = "roles/privilegedaccessmanager.admin"
  member  = "serviceAccount:${module.security.terraform_service_account_email}"
}

resource "google_privileged_access_manager_entitlement" "human_emergency" {
  for_each             = local.human_emergency_roles
  parent               = "projects/${var.project_id}"
  location             = "global"
  entitlement_id       = "production-${each.key}"
  max_request_duration = "3600s"

  eligible_users {
    principals = [local.human_production_operator]
  }
  requester_justification_config {
    unstructured {}
  }
  # Explicit single-operator choice: no approval workflow. Every request still
  # needs a justification and has a hard one-hour expiry. Never self-approve
  # or fabricate a second approver; add a real independent approver later.
  privileged_access {
    gcp_iam_access {
      resource      = "//cloudresourcemanager.googleapis.com/projects/${var.project_id}"
      resource_type = "cloudresourcemanager.googleapis.com/Project"
      dynamic "role_bindings" {
        for_each = toset(each.value)
        content {
          role = role_bindings.value
        }
      }
    }
  }
  additional_notification_targets {
    admin_email_recipients = [var.human_operator_email]
  }
  lifecycle {
    prevent_destroy = true
  }
  depends_on = [google_project_iam_member.human_pam_service_agent, google_project_iam_member.human_pam_terraform_admin]
}

# Membership-only adoption avoids rewriting unrelated principals or PAM's
# time-limited conditional bindings. With count=0 Terraform removes the
# imported membership once; it does not recreate an empty binding forever.
resource "google_project_iam_member" "human_owner_migration" {
  count   = var.human_owner_migration_adopt ? 1 : 0
  project = var.project_id
  role    = "roles/owner"
  member  = local.human_production_operator
}

# Stage one adopts the existing grant in the reviewed plan itself. Stage two
# disables this block and destroys the adopted membership through Terraform.
import {
  for_each = var.human_owner_migration_adopt ? toset(["operator"]) : toset([])
  to       = google_project_iam_member.human_owner_migration[0]
  id       = "${var.project_id} roles/owner ${local.human_production_operator}"
}
