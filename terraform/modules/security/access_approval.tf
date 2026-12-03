resource "google_project_service" "access_approval" {
  count = var.enable_access_approval ? 1 : 0

  project            = var.project_id
  service            = "accessapproval.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_access_approval_settings" "production" {
  count = var.enable_access_approval ? 1 : 0

  project_id          = var.project_id
  notification_emails = [var.access_approval_approver_email]
  deletion_policy     = "PREVENT"

  enrolled_services {
    cloud_product    = "all"
    enrollment_level = "BLOCK_ALL"
  }

  lifecycle {
    precondition {
      condition     = var.access_approval_approver_email != null && var.access_approval_approver_email != ""
      error_message = "access_approval_approver_email must be set when Access Approval is enabled."
    }
  }

  depends_on = [google_project_service.access_approval]
}

resource "google_project_iam_member" "access_approval_approver" {
  count = var.enable_access_approval ? 1 : 0

  project = var.project_id
  role    = "roles/accessapproval.approver"
  member  = "user:${var.access_approval_approver_email}"
}

resource "google_project_iam_member" "terraform_access_approval_config" {
  count = var.enable_access_approval ? 1 : 0

  project = var.project_id
  role    = "roles/accessapproval.configEditor"
  member  = "serviceAccount:${google_service_account.terraform.email}"
}
