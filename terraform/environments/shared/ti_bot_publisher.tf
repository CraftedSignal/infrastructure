# Image publishing must not reuse the Terraform administrator. Registry cache
# images live in this same repository; no state, IAM administration or KMS role
# is required by the publisher.
resource "google_service_account" "ti_bot_publish" {
  project      = var.project_id
  account_id   = "sa-ti-publish"
  display_name = "TI image publisher"
  description  = "Keyless image and registry-cache publisher for the TI deployment workflow"
}

resource "google_artifact_registry_repository_iam_member" "ti_bot_publish_writer" {
  project    = var.project_id
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.ti_bot_publish.email}"
}

resource "google_service_account_iam_member" "threat_bot_publish_workload_identity" {
  service_account_id = google_service_account.ti_bot_publish.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-threat-bot.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [google_iam_workload_identity_pool_provider.github]
}
