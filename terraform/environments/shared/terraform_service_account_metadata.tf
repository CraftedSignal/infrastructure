# The provider refreshes each managed service account by its numeric ID. This
# permits metadata and policy reads without service-account impersonation or mutation.
resource "google_project_iam_custom_role" "terraform_service_account_metadata" {
  project     = var.project_id
  role_id     = "terraformServiceAccountMetadata"
  title       = "Terraform service account metadata reader"
  description = "Read service account metadata and IAM policies during Terraform refresh."
  permissions = ["iam.serviceAccounts.get", "iam.serviceAccounts.getIamPolicy"]
}

resource "google_project_iam_member" "terraform_service_account_metadata" {
  project = var.project_id
  role    = google_project_iam_custom_role.terraform_service_account_metadata.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}
