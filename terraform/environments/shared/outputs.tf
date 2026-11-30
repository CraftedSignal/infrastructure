# gcp-infrastructure/terraform/environments/shared/outputs.tf
output "artifact_registry_url" {
  description = "Artifact Registry URL for container images"
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.containers.repository_id}"
}

output "workload_identity_pool_name" {
  description = "Workload Identity Pool resource name"
  value       = google_iam_workload_identity_pool.github.name
}

output "workload_identity_provider_name" {
  description = "Workload Identity Provider resource name"
  value       = google_iam_workload_identity_pool_provider.github.name
}

output "terraform_service_account_email" {
  description = "Terraform service account email (shared)"
  value       = google_service_account.terraform.email
}

output "error_reporting_service_account_email" {
  description = "Service account email for the error-reporting GitHub Actions release workflow"
  value       = google_service_account.error_reporting.email
}

output "error_reporting_workload_identity_provider" {
  description = "Workload Identity Provider resource name for the error-reporting repo"
  value       = google_iam_workload_identity_pool_provider.github.name
}

output "downloads_artifact_registry_url" {
  description = "Artifact Registry URL for download-gate images"
  value       = var.enable_downloads ? "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.downloads[0].repository_id}" : null
}

output "downloads_release_service_account_email" {
  description = "Service account email for the downloads GitHub Actions release workflow"
  value       = var.enable_downloads ? google_service_account.downloads_release[0].email : null
}

output "prod_project_id" {
  description = "Production project ID"
  value       = google_project.prod.project_id
}

output "prod_project_number" {
  description = "Production project number"
  value       = google_project.prod.number
}

output "billing_export_dataset" {
  description = "BigQuery dataset that receives the Cloud Billing export (enable the export manually in the Billing console)."
  value       = google_bigquery_dataset.billing_export.dataset_id
}

output "billing_cost_dashboard_datasource_url" {
  description = "Looker Studio deep link: creates a BigQuery data source over the cost view. Enable the billing export and set enable_billing_export_view=true first."
  value       = "https://lookerstudio.google.com/datasources/create?connectorId=2&projectId=${var.project_id}&datasetId=${google_bigquery_dataset.billing_export.dataset_id}&tableId=cost_by_service_daily"
}
