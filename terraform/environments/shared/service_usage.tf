resource "google_project_iam_custom_role" "terraform_service_usage" {
  project     = var.project_id
  role_id     = "terraformServiceUsageEnableOnly"
  title       = "Terraform Service Usage Enable Only"
  description = "Enable and inspect APIs; Terraform automation cannot disable services such as Cloud Logging or Monitoring."
  permissions = [
    "serviceusage.operations.get",
    "serviceusage.services.enable",
    "serviceusage.services.get",
    "serviceusage.services.list",
    "serviceusage.services.use",
  ]
}

resource "google_project_iam_member" "terraform_service_usage" {
  project = var.project_id
  role    = google_project_iam_custom_role.terraform_service_usage.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}