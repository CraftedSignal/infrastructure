locals {
  enabled       = var.container_image != ""
  origins       = ["https://convert.craftedsignal.io"]
  domains       = ["convert.craftedsignal.io"]
  name          = "query-converter-reports"
  report_filter = "logName=\"projects/${var.project_id}/logs/query-converter-reports\""
}

resource "google_project" "reporting" {
  project_id          = var.project_id
  name                = "CraftedSignal Query Reports"
  org_id              = var.org_id
  billing_account     = var.billing_account
  auto_create_network = false
  deletion_policy     = "PREVENT"
  labels = {
    managed-by = "terraform"
    purpose    = "query-converter"
  }
}
resource "google_project_service" "reporting" {
  for_each = toset([
    "artifactregistry.googleapis.com", "iam.googleapis.com", "orgpolicy.googleapis.com",
    "logging.googleapis.com", "recaptchaenterprise.googleapis.com", "run.googleapis.com", "storage.googleapis.com",
  ])
  project            = google_project.reporting.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "collector" {
  project       = google_project.reporting.project_id
  location      = var.region
  repository_id = local.name
  format        = "DOCKER"
  description   = "Operator-promoted collector images; public frontend CI has no access."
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
  depends_on = [google_project_service.reporting]
}

resource "google_recaptcha_enterprise_key" "reporting" {
  project      = google_project.reporting.project_id
  display_name = "Query converter explicit reports"
  web_settings {
    integration_type  = "SCORE"
    allow_all_domains = false
    allowed_domains   = local.domains
  }
  # Ordinary score-only Enterprise tokens, assessed server-side. No WAF
  # CHALLENGE_PAGE/SESSION_TOKEN key and no redirect/challenge policy.
  depends_on = [google_project_service.reporting]
}

resource "google_service_account" "collector" {
  project      = google_project.reporting.project_id
  account_id   = local.name
  display_name = "Query report collector"
  depends_on   = [google_project_service.reporting]
}
resource "google_project_iam_member" "collector" {
  for_each = toset(["roles/logging.logWriter", "roles/recaptchaenterprise.agent"])
  project  = google_project.reporting.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.collector.email}"
}

# Small metadata/pointer entries go to one private regional logging bucket.
# Raw report objects live in the separate private report_storage.tf bucket.
resource "google_logging_project_bucket_config" "reports" {
  project        = google_project.reporting.project_id
  location       = var.region
  bucket_id      = local.name
  retention_days = 30
  depends_on     = [google_project_service.reporting]
}
resource "google_logging_project_sink" "reports" {
  project     = google_project.reporting.project_id
  name        = local.name
  destination = "logging.googleapis.com/${google_logging_project_bucket_config.reports.id}"
  filter      = local.report_filter
}
resource "google_logging_project_exclusion" "reports_default" {
  project     = google_project.reporting.project_id
  name        = "query-reports-private-bucket-only"
  description = "Do not retain a second report metadata copy in _Default."
  filter      = local.report_filter
}
resource "google_logging_project_exclusion" "request_logs" {
  project     = google_project.reporting.project_id
  name        = "query-collector-no-access-logs"
  description = "Request URLs can be attacker-controlled; do not retain Cloud Run request logs."
  filter      = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${local.name}\" AND log_id(\"run.googleapis.com/requests\")"
}
resource "google_logging_log_view" "reports" {
  name        = "reports"
  bucket      = google_logging_project_bucket_config.reports.id
  description = "Private consented query report metadata and object pointers"
  filter      = "LOG_ID(\"query-converter-reports\")"
}
resource "google_logging_log_view_iam_member" "readers" {
  for_each = var.report_readers
  parent   = google_logging_log_view.reports.parent
  location = google_logging_log_view.reports.location
  bucket   = google_logging_log_view.reports.bucket
  name     = google_logging_log_view.reports.name
  role     = "roles/logging.viewAccessor"
  member   = each.value
}

resource "google_cloud_run_v2_service" "collector" {
  count                = local.enabled ? 1 : 0
  project              = google_project.reporting.project_id
  location             = var.region
  name                 = local.name
  ingress              = "INGRESS_TRAFFIC_ALL"
  default_uri_disabled = false
  invoker_iam_disabled = true
  deletion_protection  = true

  template {
    service_account                  = google_service_account.collector.email
    timeout                          = "15s"
    max_instance_request_concurrency = 1
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image = var.container_image
      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
        cpu_idle          = true
        startup_cpu_boost = false
      }
      ports {
        container_port = 8080
      }
      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = google_project.reporting.project_id
      }
      env {
        name  = "ALLOWED_ORIGINS"
        value = join(",", local.origins)
      }
      env {
        name  = "BOT_SITE_KEY"
        value = google_recaptcha_enterprise_key.reporting.name
      }
      env {
        name  = "REPORT_HOST"
        value = var.report_domain
      }
      env {
        name  = "REPORT_BUCKET"
        value = google_storage_bucket.reports.name
      }
    }
  }
  lifecycle {
    precondition {
      condition     = startswith(var.container_image, "${var.region}-docker.pkg.dev/${var.project_id}/${local.name}/collector@sha256:")
      error_message = "The image must be promoted into this dedicated project's reporting repository."
    }
  }
  depends_on = [google_project_iam_member.collector, google_logging_project_sink.reports, google_logging_project_exclusion.reports_default, google_logging_project_exclusion.request_logs, google_org_policy_policy.reporting_ingress, google_storage_bucket.reports, google_storage_bucket_iam_member.collector_reports]
}
