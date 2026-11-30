# Registry, release identity and pull access for the download gate
# (CraftedSignal/downloads). The Cloud Run service, its secrets and its
# Firestore database live in production: terraform/environments/prod/downloads.tf.

# A repository of its own, as for error-reporting: the release identity below
# can then write download-gate images and nothing else.
resource "google_artifact_registry_repository" "downloads" {
  count         = var.enable_downloads ? 1 : 0
  location      = var.region
  repository_id = "downloads"
  description   = "Container image for the CraftedSignal download gate"
  format        = "DOCKER"

  cleanup_policies {
    id     = "keep-tagged"
    action = "KEEP"
    condition {
      tag_state = "TAGGED"
    }
  }

  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"
    most_recent_versions {
      keep_count = 3
    }
  }

  cleanup_policies {
    id     = "delete-old-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "604800s" # 7 days
    }
  }
}

# Allow the prod Cloud Run service agent to pull the download-gate image from
# the shared project. The prod Terraform deployer's read access is the
# "prod-terraform-downloads" entry in local.artifact_registry_reader_bindings.
resource "google_artifact_registry_repository_iam_member" "downloads_prod_reader" {
  count      = var.enable_downloads ? 1 : 0
  project    = var.project_id
  location   = google_artifact_registry_repository.downloads[0].location
  repository = google_artifact_registry_repository.downloads[0].name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:service-${google_project.prod.number}@serverless-robot-prod.iam.gserviceaccount.com"
}

# --- Downloads release CI service account (shared) ---

# GitHub receives no key: OIDC can impersonate this writer only from the
# downloads repository, and the writer is scoped to the one repository above.
resource "google_service_account" "downloads_release" {
  count        = var.enable_downloads ? 1 : 0
  project      = var.project_id
  account_id   = "sa-downloads-release"
  display_name = "Downloads Release CI"
  description  = "Keyless GitHub Actions publisher for download-gate images"
}

resource "google_artifact_registry_repository_iam_member" "downloads_release_writer" {
  count      = var.enable_downloads ? 1 : 0
  project    = var.project_id
  location   = google_artifact_registry_repository.downloads[0].location
  repository = google_artifact_registry_repository.downloads[0].name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.downloads_release[0].email}"
}

# Bind the publisher to one signed workflow identity on main. The provider also
# requires the private repository name and immutable ID to match.
locals {
  downloads_release_principal_set = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${var.downloads_github_repo}/.github/workflows/release.yml@refs/heads/main"
}

resource "google_service_account_iam_member" "downloads_release_workload_identity" {
  count              = var.enable_downloads ? 1 : 0
  service_account_id = google_service_account.downloads_release[0].name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.downloads_release_principal_set

  depends_on = [google_iam_workload_identity_pool_provider.github]
}
