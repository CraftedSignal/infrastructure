# terraform/modules/downloads/main.tf
#
# Download gate for on-prem license holders (CraftedSignal/downloads):
#   - signs a license holder in against the active-license list published by
#     the licensing repository, read through one GitHub App;
#   - streams release files from the releases repository, read through a
#     second GitHub App;
#   - keeps sessions and the download log in its own Firestore database
#     (firestore.tf).
#
# Terraform creates the two secret containers and never a version. Add the
# GitHub App private keys (PEM) out of band, before the first image is pinned:
#
#   gcloud secrets versions add \
#     downloads-github-app-private-key-${var.environment} --data-file=<pem>
#   gcloud secrets versions add \
#     downloads-licenses-github-app-private-key-${var.environment} --data-file=<pem>

locals {
  service_name       = "downloads-${var.environment}"
  service_account_id = "downloads-${var.environment}"

  # The release workflow has to publish an image before a digest can be pinned.
  # With no image, only the identity, the secret containers and the database
  # exist; the service, its load balancer and its alerts follow the first pin.
  deploy_service = var.image != ""
}

# --- Required APIs --------------------------------------------------------

resource "google_project_service" "run" {
  project            = var.project_id
  service            = "run.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "firestore" {
  project            = var.project_id
  service            = "firestore.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "secretmanager" {
  project            = var.project_id
  service            = "secretmanager.googleapis.com"
  disable_on_destroy = false
}

# --- Service account for the Cloud Run runtime ---------------------------

resource "google_service_account" "downloads" {
  project      = var.project_id
  account_id   = local.service_account_id
  display_name = "Download gate (${var.environment})"
  description  = "Cloud Run runtime SA for the CraftedSignal on-prem download gate."
}

# --- Secrets -------------------------------------------------------------

resource "google_secret_manager_secret" "github_app_private_key" {
  project   = var.project_id
  secret_id = "downloads-github-app-private-key-${var.environment}"

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }

  dynamic "topics" {
    for_each = var.secret_rotation_topic != "" && var.secret_rotation_next_time != "" ? [var.secret_rotation_topic] : []
    content {
      name = topics.value
    }
  }

  dynamic "rotation" {
    for_each = var.secret_rotation_topic != "" && var.secret_rotation_next_time != "" ? [var.secret_rotation_next_time] : []
    content {
      next_rotation_time = rotation.value
      rotation_period    = "5184000s"
    }
  }

  depends_on = [google_project_service.secretmanager]
}

resource "google_secret_manager_secret" "licenses_github_app_private_key" {
  project   = var.project_id
  secret_id = "downloads-licenses-github-app-private-key-${var.environment}"

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }

  dynamic "topics" {
    for_each = var.secret_rotation_topic != "" && var.secret_rotation_next_time != "" ? [var.secret_rotation_topic] : []
    content {
      name = topics.value
    }
  }

  dynamic "rotation" {
    for_each = var.secret_rotation_topic != "" && var.secret_rotation_next_time != "" ? [var.secret_rotation_next_time] : []
    content {
      next_rotation_time = rotation.value
      rotation_period    = "5184000s"
    }
  }

  depends_on = [google_project_service.secretmanager]
}

# --- IAM: the runtime SA reads exactly its two secrets --------------------

resource "google_secret_manager_secret_iam_member" "github_app_private_key_access" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.github_app_private_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.downloads.email}"
}

resource "google_secret_manager_secret_iam_member" "licenses_github_app_private_key_access" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.licenses_github_app_private_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.downloads.email}"
}

# --- Cloud Run service (scratch image, non-root, listens on $PORT) --------

resource "google_cloud_run_v2_service" "downloads" {
  count    = local.deploy_service ? 1 : 0
  project  = var.project_id
  name     = local.service_name
  location = var.region

  # Only accept traffic routed by the load balancer in lb.tf, so the
  # *.run.app URL cannot bypass Cloud Armor. INGRESS_TRAFFIC_INTERNAL_
  # LOAD_BALANCER admits external HTTPS load balancers that use a serverless
  # NEG (our case).
  ingress = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.downloads.email

    # A release file is 50-60 MB and is streamed, not buffered; a slow line
    # needs far longer than the default request timeout.
    timeout = "${var.request_timeout_seconds}s"

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    containers {
      image = var.image

      resources {
        limits = {
          cpu    = var.cpu_limit
          memory = var.memory_limit
        }
        cpu_idle = true
      }

      # Probe every second so a cold start is not held back by a probe period.
      startup_probe {
        period_seconds    = 1
        timeout_seconds   = 1
        failure_threshold = 30

        http_get {
          path = "/healthz"
        }
      }

      liveness_probe {
        period_seconds  = 30
        timeout_seconds = 5

        http_get {
          path = "/healthz"
        }
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "FIRESTORE_DATABASE"
        value = google_firestore_database.downloads.name
      }
      env {
        name  = "GITHUB_APP_ID"
        value = var.github_app_id
      }
      env {
        name  = "GITHUB_INSTALLATION_ID"
        value = var.github_installation_id
      }
      env {
        name  = "GITHUB_REPO"
        value = var.github_repo
      }
      env {
        name  = "LICENSES_GITHUB_APP_ID"
        value = var.licenses_github_app_id
      }
      env {
        name  = "LICENSES_GITHUB_INSTALLATION_ID"
        value = var.licenses_github_installation_id
      }
      env {
        name  = "LICENSES_REPO"
        value = var.licenses_repo
      }
      env {
        name  = "LICENSES_PATH"
        value = var.licenses_path
      }
      env {
        name  = "DAILY_DOWNLOAD_LIMIT"
        value = tostring(var.daily_download_limit)
      }
      # Every address that connects to the service or appends itself to
      # X-Forwarded-For. The service takes the rightmost entry outside this
      # list as the client; the load balancer appends its forwarding-rule
      # address after the client's.
      env {
        name  = "TRUSTED_PROXIES"
        value = join(",", concat(var.trusted_proxy_ranges, [google_compute_global_address.downloads[0].address]))
      }
      env {
        name = "GITHUB_APP_PRIVATE_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.github_app_private_key.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "LICENSES_GITHUB_APP_PRIVATE_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.licenses_github_app_private_key.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  # Terraform owns image rollouts: changing var.image must create a revision.
  # Only deployment-client metadata is ignored below.

  # Serve the newest revision; a revision pinned by hand otherwise stays pinned
  # and every later deploy creates a revision that serves nothing.
  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }
  lifecycle {
    ignore_changes = [
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.run,
    google_secret_manager_secret_iam_member.github_app_private_key_access,
    google_secret_manager_secret_iam_member.licenses_github_app_private_key_access,
    google_project_iam_member.firestore_user,
  ]
}
