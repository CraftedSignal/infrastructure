# Publish scanned cleanup images without Terraform administration or state access.
resource "google_service_account" "kms_publish" {
  project      = var.project_id
  account_id   = "sa-kms-publish"
  display_name = "KMS cleanup image publisher"
  description  = "Keyless registry publisher for the KMS cleanup build workflow"
}

resource "google_artifact_registry_repository_iam_member" "kms_publish_writer" {
  project    = var.project_id
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.kms_publish.email}"
}

resource "google_service_account_iam_member" "kms_publish_workload_identity" {
  service_account_id = google_service_account.kms_publish.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-kms-version-cleanup.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [google_iam_workload_identity_pool_provider.github]
}
