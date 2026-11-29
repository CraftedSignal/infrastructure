# Registry, release identity and pull access for the download gate
# (CraftedSignal/downloads). The Cloud Run service, its secrets and its
# Firestore database live in production: terraform/environments/prod/downloads.tf.

# A repository of its own, as for error-reporting: the release identity below
# can then write download-gate images and nothing else.
resource "google_artifact_registry_repository" "downloads" {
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
  project    = var.project_id
  location   = google_artifact_registry_repository.downloads.location
  repository = google_artifact_registry_repository.downloads.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:service-${google_project.prod.number}@serverless-robot-prod.iam.gserviceaccount.com"
}

# --- Downloads release CI service account (shared) ---

# GitHub receives no key: OIDC can impersonate this writer only from the
# downloads repository, and the writer is scoped to the one repository above.
resource "google_service_account" "downloads_release" {
  project      = var.project_id
  account_id   = "sa-downloads-release"
  display_name = "Downloads Release CI"
  description  = "Keyless GitHub Actions publisher for download-gate images"
}

resource "google_artifact_registry_repository_iam_member" "downloads_release_writer" {
  project    = var.project_id
  location   = google_artifact_registry_repository.downloads.location
  repository = google_artifact_registry_repository.downloads.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.downloads_release.email}"
}

# Bound by the mapped repository attribute, not by subject: the provider's
# attribute condition already admits only private, refs/heads/main tokens whose
# repository name and immutable ID are paired in var.github_repository_ids, and
# the subject format a new repository issues (name-only or owner/repository IDs)
# is not known before its first workflow run.
locals {
  downloads_release_principal_set = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.downloads_github_repo}"
}

resource "google_service_account_iam_member" "downloads_release_workload_identity" {
  service_account_id = google_service_account.downloads_release.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.downloads_release_principal_set

  depends_on = [google_iam_workload_identity_pool_provider.github]
}
