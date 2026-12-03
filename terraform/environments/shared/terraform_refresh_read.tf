# Read managed billing dataset and table metadata without granting billing rows.
resource "google_project_iam_custom_role" "terraform_dataset_metadata" {
  project     = var.project_id
  role_id     = "terraformDatasetMetadata"
  title       = "Terraform dataset metadata reader"
  description = "Read BigQuery dataset and table metadata during Terraform refresh."
  permissions = ["bigquery.datasets.get", "bigquery.tables.get"]
}

resource "google_project_iam_member" "terraform_dataset_metadata" {
  project = var.project_id
  role    = google_project_iam_custom_role.terraform_dataset_metadata.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# Organization-wide policies must be readable at the organization resource;
# the predefined viewer grants read-only policy and constraint metadata.
resource "google_organization_iam_member" "terraform_org_policy_reader" {
  org_id = var.org_id
  role   = "roles/orgpolicy.policyViewer"
  member = "serviceAccount:${google_service_account.terraform.email}"
}
