locals {
  service_name = "error-reporting-${var.environment}"
  sa_id        = "error-reporting-${var.environment}"
}

# --- Required APIs ----------------------------------------------------------

resource "google_project_service" "run" {
  project            = var.project_id
  service            = "run.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "secretmanager" {
  project            = var.project_id
  service            = "secretmanager.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "artifactregistry" {
  project            = var.project_id
  service            = "artifactregistry.googleapis.com"
  disable_on_destroy = false
}

# --- Service account (least privilege) --------------------------------------

resource "google_service_account" "ingest" {
  project      = var.project_id
  account_id   = local.sa_id
  display_name = "Error reporting ingestor (${var.environment})"
  description  = "Cloud Run runtime SA for the CraftedSignal error reporting ingestor."
}

# --- Secrets ----------------------------------------------------------------

resource "google_secret_manager_secret" "private_keys" {
  project   = var.project_id
  secret_id = "error-reporting-private-keys-${var.environment}"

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

resource "google_secret_manager_secret" "slack_webhook" {
  project   = var.project_id
  secret_id = "error-reporting-slack-webhook-${var.environment}"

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

resource "google_secret_manager_secret_iam_member" "private_keys_access" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.private_keys.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.ingest.email}"
}

resource "google_secret_manager_secret_iam_member" "slack_webhook_access" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.slack_webhook.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.ingest.email}"
}

# --- Cloud Run service (distroless container) -------------------------------

resource "google_cloud_run_v2_service" "ingest" {
  project             = var.project_id
  name                = local.service_name
  location            = var.region
  deletion_protection = false

  # With a custom domain + Cloud Armor LB, only accept LB-routed traffic so
  # the *.run.app URL cannot bypass WAF / rate limits.
  ingress = var.domain != "" ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  custom_audiences = local.budget_notifications_enabled ? [local.budget_audience] : []

  template {
    service_account = google_service_account.ingest.email

    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instances
    }

    containers {
      image = var.container_image

      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
        cpu_idle = true
      }

      dynamic "env" {
        for_each = local.budget_environment
        content {
          name  = env.key
          value = env.value
        }
      }

      env {
        name  = "PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }
      env {
        name = "ERROR_REPORTING_PRIVATE_KEYS"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.private_keys.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "SLACK_WEBHOOK_URL"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.slack_webhook.secret_id
            version = "latest"
          }
        }
      }
      env {
        name  = "SLACK_CHANNEL"
        value = var.slack_channel
      }
    }
  }

  # Serve the newly deployed image even if a historical rollback pinned traffic
  # to an older revision. The provider otherwise preserves that computed pin.
  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }

  # Terraform owns the runtime image. Error-reporting deployment automation
  # must update the Terraform image pin before an infrastructure apply.
  # Ignore only client bookkeeping written by deployment tools.
  lifecycle {
    ignore_changes = [
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.run,
    google_project_service.artifactregistry,
    google_secret_manager_secret_iam_member.private_keys_access,
    google_secret_manager_secret_iam_member.slack_webhook_access,
  ]
}

# Allow unauthenticated invocation. Spam is prevented by NaCl sealed-box
# encryption: only a binary with the embedded public key can produce decryptable
# reports.
resource "google_cloud_run_v2_service_iam_member" "invoker" {
  project  = google_cloud_run_v2_service.ingest.project
  location = google_cloud_run_v2_service.ingest.location
  name     = google_cloud_run_v2_service.ingest.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
