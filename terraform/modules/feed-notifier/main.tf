# gcp-infrastructure/terraform/modules/feed-notifier/main.tf
#
# Self-service alert subscriptions for the public threat feed:
#   - HTTP form on the Hugo site posts subscriptions to this Cloud Run
#     service. Magic-link verification, Firestore for storage.
#   - threat-feed's Site Deploy workflow POSTs new-brief events to the
#     internal /dispatch endpoint (bearer-token authed); the service
#     fans out to email/Slack/Teams per subscriber filter.
#
# Gmail API is the email channel, using keyless domain-wide delegation.
# Set the dispatch token out-of-band:
#
#   openssl rand -hex 32 | gcloud secrets versions add \
#     feed-notifier-dispatch-token-${var.environment} --data-file=-

locals {
  service_name          = "feed-notifier-${var.environment}"
  service_account_id    = "feed-notifier-${var.environment}"
  dispatch_token_secret = "feed-notifier-dispatch-token-${var.environment}"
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

resource "google_project_service" "iamcredentials" {
  project            = var.project_id
  service            = "iamcredentials.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "gmail" {
  project            = var.project_id
  service            = "gmail.googleapis.com"
  disable_on_destroy = false
}

# --- Firestore Native database -------------------------------------------

resource "google_firestore_database" "default" {
  count       = var.create_firestore ? 1 : 0
  project     = var.project_id
  name        = "(default)"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"

  # Once created, the location can't change. Don't accidentally tear it
  # down — subscribers' verified addresses live here.
  deletion_policy                   = "ABANDON"
  delete_protection_state           = "DELETE_PROTECTION_ENABLED"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_ENABLED"

  depends_on = [google_project_service.firestore]
}

# --- Service account for the Cloud Run runtime ---------------------------

resource "google_service_account" "notifier" {
  project      = var.project_id
  account_id   = local.service_account_id
  display_name = "Feed notifier (${var.environment})"
  description  = "Cloud Run runtime SA for the public threat-feed alert subscription service."
}

# Keyless domain-wide delegation: the runtime SA signs its own delegated
# Gmail tokens via the IAM Credentials API, so it needs tokenCreator on itself.
resource "google_service_account_iam_member" "notifier_self_token_creator" {
  service_account_id = google_service_account.notifier.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.notifier.email}"
}

# --- Secrets -------------------------------------------------------------

resource "google_secret_manager_secret" "dispatch_token" {
  project   = var.project_id
  secret_id = local.dispatch_token_secret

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

# --- IAM: runtime SA can read its secrets and read/write Firestore -------

resource "google_secret_manager_secret_iam_member" "dispatch_token_access" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.dispatch_token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.notifier.email}"
}

# Custom role with just the Firestore operations the notifier actually
# performs (CRUD on subscription docs + transactional reads via Get and
# Delete inside RunTransaction). Replaces the project-wide
# roles/datastore.user grant so a compromised notifier instance can't
# read or modify any other Datastore-mode collection in the project.
#
# Firestore Native operations map to the legacy "datastore.*" permission
# names. The set below is what google.cloud.firestore needs at runtime:
#
#   .Collection().Doc().Get/Set/Update/Delete  → entities.{get,create,update,delete}
#   .Where().Documents()                       → entities.list (+ get)
#   .RunTransaction()                          → entities.* + databases.get
#
# datastore.databases.get is included because the Go client probes the
# database on first use to confirm it exists before issuing any RPCs.
resource "google_project_iam_custom_role" "notifier_firestore" {
  project     = var.project_id
  role_id     = replace("FeedNotifier_${var.environment}_Firestore", "-", "_")
  title       = "Feed Notifier Firestore (${var.environment})"
  description = "Minimum Firestore CRUD scope for the feed-notifier Cloud Run runtime."
  stage       = "GA"
  permissions = [
    "datastore.databases.get",
    "datastore.entities.create",
    "datastore.entities.delete",
    "datastore.entities.get",
    "datastore.entities.list",
    "datastore.entities.update",
  ]
}

resource "google_project_iam_member" "firestore_user" {
  project = var.project_id
  role    = google_project_iam_custom_role.notifier_firestore.id
  member  = "serviceAccount:${google_service_account.notifier.email}"
}

# --- Cloud Run service ---------------------------------------------------

resource "google_cloud_run_v2_service" "notifier" {
  project  = var.project_id
  name     = local.service_name
  location = var.region

  # With the LB in front, only accept LB-routed traffic so the *.run.app
  # URL can't bypass Cloud Armor / reCAPTCHA. INGRESS_TRAFFIC_INTERNAL_
  # LOAD_BALANCER admits both internal LBs and external HTTPS LBs that
  # use a serverless NEG (our case).
  ingress = local.use_lb ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.notifier.email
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

      env {
        name  = "PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }
      env {
        name  = "LOG_LEVEL"
        value = var.log_level
      }
      env {
        name  = "SITE_ORIGIN"
        value = var.site_origin
      }
      env {
        name  = "SERVICE_URL"
        value = var.service_url
      }
      env {
        name  = "SMTP_FROM"
        value = var.smtp_from
      }
      env {
        name  = "MAILER_BACKEND"
        value = "gmail"
      }
      env {
        name  = "GMAIL_SUBJECT"
        value = var.gmail_subject
      }
      env {
        name = "DISPATCH_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.dispatch_token.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  # Terraform owns image rollouts: changing var.image must create a revision.
  # Only deployment-client metadata is ignored below.

  # Serve the newest revision. A revision pinned by hand (e.g. a rollback with
  # `gcloud run services update-traffic --to-revisions`) otherwise stays pinned
  # forever and every later deploy creates a revision that serves nothing; on
  # 2026-11-12 three services were still pinned to 2026-10-20 revisions.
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
    google_project_service.iamcredentials,
    google_project_service.gmail,
    google_secret_manager_secret_iam_member.dispatch_token_access,
  ]
}

# Public endpoints (subscribe/verify/unsubscribe) need to be reachable
# from the static site. The /dispatch endpoint is internally bearer-
# authed, not exposed at the IAM layer.
resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = var.public_invocation ? 1 : 0
  project  = google_cloud_run_v2_service.notifier.project
  location = google_cloud_run_v2_service.notifier.location
  name     = google_cloud_run_v2_service.notifier.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# --- Cloud Scheduler: drain pending_dispatch queues -----------------------

# Cloud Scheduler isn't enabled by default on new projects.
resource "google_project_service" "scheduler" {
  project            = var.project_id
  service            = "cloudscheduler.googleapis.com"
  disable_on_destroy = false
}

# Cloud Scheduler reads the dispatch token from Secret Manager at apply
# time and bakes it into the job's HTTP header. Rotating the secret
# requires re-running terraform apply (or recreating the job). Use a
# custom header because Cloud Scheduler reserves Authorization for its
# OIDC/OAuth token handling.
data "google_secret_manager_secret_version" "dispatch_token" {
  secret  = local.dispatch_token_secret
  project = var.project_id
}

# /flush-pending drains every queue with first_queued_at older than the
# 5-min server-side debounce. Running every 10 min gives subscribers a
# minimum 5-min and worst-case ~15-min wait between the first matched
# brief and the email — short enough to feel responsive, long enough to
# coalesce Threat Bot's chore-commit cadence into a single message.
resource "google_cloud_scheduler_job" "flush_pending" {
  name             = "feed-notifier-flush-${var.environment}"
  description      = "Drains per-subscriber pending_dispatch queues into batched emails / webhooks."
  schedule         = "*/10 * * * *"
  time_zone        = "UTC"
  region           = var.region
  project          = var.project_id
  attempt_deadline = "120s"

  http_target {
    http_method = "POST"
    uri         = "${var.service_url}/flush-pending"
    body        = base64encode("{}")

    headers = {
      "Content-Type"     = "application/json"
      "X-Dispatch-Token" = data.google_secret_manager_secret_version.dispatch_token.secret_data
    }
  }

  depends_on = [
    google_project_service.scheduler,
    google_cloud_run_v2_service.notifier,
  ]
}
