# The production TI deploy workflow scans the immutable shared image before
# updating the workload. It needs pull access only; publishing uses the
# separate sa-ti-publish identity.
resource "google_artifact_registry_repository_iam_member" "ti_bot_deploy_reader" {
  project    = var.project_id
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:sa-deploy-prod@${var.prod_project_id}.iam.gserviceaccount.com"
}
