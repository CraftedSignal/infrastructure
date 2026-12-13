terraform {
  required_providers {
    google = { source = "hashicorp/google", version = ">= 7.31.0, < 9.0.0" }
  }
}

variable "project_id" { type = string }
variable "region" { type = string }
variable "bucket_name" { type = string }
variable "security_policy_id" { type = string }
variable "image" {
  type    = string
  default = ""
  validation {
    condition     = var.image == "" || can(regex("^europe-west1-docker[.]pkg[.]dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:[0-9a-f]{64}$", var.image))
    error_message = "The reader requires an immutable image from the existing canonical threat-bot repository."
  }
}

locals {
  enabled = var.image != ""
  readable_objects = join(" || ", flatten([
    for namespace in ["feed", "web"] : [
      "resource.name.startsWith('projects/_/buckets/${var.bucket_name}/objects/public-catalog/${namespace}/objects/sha256/')",
      "resource.name.startsWith('projects/_/buckets/${var.bucket_name}/objects/public-catalog/${namespace}/snapshots/sha256/')",
      "resource.name == 'projects/_/buckets/${var.bucket_name}/objects/public-catalog/${namespace}/head/current.json'",
    ]
  ]))
}

resource "google_service_account" "reader" {
  count        = local.enabled ? 1 : 0
  project      = var.project_id
  account_id   = "feed-reader-prod"
  display_name = "Read verified public feed and website snapshots"
}

resource "google_project_iam_custom_role" "reader" {
  count       = local.enabled ? 1 : 0
  project     = var.project_id
  role_id     = "feedCatalogReader"
  title       = "Get verified public catalog objects"
  permissions = ["storage.objects.get"]
}

resource "google_storage_bucket_iam_member" "reader" {
  count  = local.enabled ? 1 : 0
  bucket = var.bucket_name
  role   = google_project_iam_custom_role.reader[0].id
  member = "serviceAccount:${google_service_account.reader[0].email}"
  condition {
    title      = "Approved feed and web snapshots only"
    expression = local.readable_objects
  }
}

resource "google_cloud_run_v2_service" "reader" {
  count                = local.enabled ? 1 : 0
  project              = var.project_id
  name                 = "feed-reader-prod"
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = true
  deletion_protection  = true
  template {
    service_account                  = google_service_account.reader[0].email
    timeout                          = "60s"
    max_instance_request_concurrency = 8
    scaling {
      min_instance_count = 0
      max_instance_count = 5
    }
    containers {
      image   = var.image
      command = ["/app/feed-reader"]
      ports { container_port = 8080 }
      env {
        name  = "FEED_BUCKET"
        value = var.bucket_name
      }
      env {
        name  = "FEED_ORIGIN"
        value = "https://feed.craftedsignal.io"
      }
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true
      }
      startup_probe {
        failure_threshold = 10
        period_seconds    = 10
        http_get {
          path = "/_health"
          port = 8080
        }
      }
    }
  }
  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }
  lifecycle {
    ignore_changes = [client, client_version]
  }
}

resource "google_compute_region_network_endpoint_group" "reader" {
  count                 = local.enabled ? 1 : 0
  project               = var.project_id
  name                  = "feed-reader-neg-prod"
  region                = var.region
  network_endpoint_type = "SERVERLESS"
  cloud_run { service = google_cloud_run_v2_service.reader[0].name }
}

resource "google_compute_backend_service" "reader" {
  count                   = local.enabled ? 1 : 0
  project                 = var.project_id
  name                    = "feed-reader-prod"
  protocol                = "HTTPS"
  load_balancing_scheme   = "EXTERNAL_MANAGED"
  timeout_sec             = 30
  security_policy         = var.security_policy_id
  enable_cdn              = true
  custom_response_headers = ["Access-Control-Allow-Origin: *"]
  cdn_policy {
    cache_mode        = "USE_ORIGIN_HEADERS"
    serve_while_stale = 0
    negative_caching  = false
    cache_key_policy {
      include_host         = true
      include_protocol     = true
      include_query_string = true
    }
  }
  backend { group = google_compute_region_network_endpoint_group.reader[0].id }
  log_config {
    enable      = true
    sample_rate = 0.1
  }
}

output "backend_service_id" { value = try(google_compute_backend_service.reader[0].id, "") }
output "runtime_service_account_email" { value = try(google_service_account.reader[0].email, "") }
