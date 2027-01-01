terraform {
  required_providers {
    google = { source = "hashicorp/google", version = ">= 7.31.0, < 9.0.0" }
  }
}

variable "project_id" { type = string }
variable "region" { type = string }
variable "runtime_service_account_email" { type = string }
variable "publisher_service_account_email" { type = string }
variable "scanner_service_account_email" { type = string }
variable "security_policy_id" { type = string }
variable "image" {
  type    = string
  default = ""
  validation {
    condition     = var.image == "" || can(regex("^[^@[:space:]]+/[^@[:space:]]+@sha256:[0-9a-f]{64}$", var.image))
    error_message = "The site image must be empty for bootstrap or pinned to a SHA-256 digest."
  }
}

resource "google_project_service" "certificate_manager" {
  project            = var.project_id
  service            = "certificatemanager.googleapis.com"
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "site" {
  project       = var.project_id
  location      = var.region
  repository_id = "feed-site"
  format        = "DOCKER"
  description   = "Immutable static threat feed images"

  # Every publication pushes the complete site as a new tagged image. Cloud Run
  # serves from its own copy, so the registry keeps what a rollback or the
  # runtime scan can ask for. KEEP wins over DELETE.
  cleanup_policy_dry_run = false

  # Terraform pins the bootstrap image to create the service.
  cleanup_policies {
    id     = "keep-bootstrap"
    action = "KEEP"
    condition {
      tag_state    = "TAGGED"
      tag_prefixes = ["bootstrap-"]
    }
  }

  # A publication is three versions: index, image and attestation.
  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"
    most_recent_versions {
      keep_count = 60
    }
  }

  cleanup_policies {
    id     = "delete-old"
    action = "DELETE"
    condition {
      tag_state  = "ANY"
      older_than = "604800s" # 7 days
    }
  }
}

resource "google_artifact_registry_repository_iam_member" "publisher" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.site.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${var.publisher_service_account_email}"
}

# The runtime security scan pulls the exact served image. Without read access
# it reports the image as unscanned and every scheduled scan fails.
resource "google_artifact_registry_repository_iam_member" "scanner" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.site.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${var.scanner_service_account_email}"
}

# Prepare both host certificates before attaching a map. Certificate maps take
# precedence over classic certificates, so notify must be covered as well.
resource "google_certificate_manager_dns_authorization" "hosts" {
  for_each   = toset(["feed", "notify"])
  project    = var.project_id
  name       = "${each.key}-craftedsignal-io"
  location   = "global"
  domain     = "${each.key}.craftedsignal.io"
  type       = "PER_PROJECT_RECORD"
  depends_on = [google_project_service.certificate_manager]
}

resource "google_certificate_manager_certificate" "hosts" {
  for_each = google_certificate_manager_dns_authorization.hosts
  project  = var.project_id
  name     = "${each.key}-craftedsignal-io"
  location = "global"
  managed {
    domains            = [each.value.domain]
    dns_authorizations = [each.value.id]
  }
}

resource "google_certificate_manager_certificate_map" "feed" {
  project    = var.project_id
  name       = "feed-and-notify-prod"
  depends_on = [google_project_service.certificate_manager]
}

resource "google_certificate_manager_certificate_map_entry" "hosts" {
  for_each     = google_certificate_manager_certificate.hosts
  project      = var.project_id
  name         = "${each.key}-craftedsignal-io"
  map          = google_certificate_manager_certificate_map.feed.name
  hostname     = "${each.key}.craftedsignal.io"
  certificates = [each.value.id]
}

# Preserve the notifier's existing default TLS identity for clients without
# SNI as well as clients matching its explicit hostname entry.
resource "google_certificate_manager_certificate_map_entry" "default" {
  project      = var.project_id
  name         = "notifier-default"
  map          = google_certificate_manager_certificate_map.feed.name
  matcher      = "PRIMARY"
  certificates = [google_certificate_manager_certificate.hosts["notify"].id]
}

resource "google_cloud_run_v2_service" "site" {
  count                = var.image != "" ? 1 : 0
  project              = var.project_id
  name                 = "feed-site-prod"
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = true
  deletion_protection  = true
  template {
    service_account                  = var.runtime_service_account_email
    timeout                          = "60s"
    max_instance_request_concurrency = 80
    scaling {
      min_instance_count = 0
      max_instance_count = 5
    }
    containers {
      image = var.image
      ports { container_port = 8080 }
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true
      }
      startup_probe {
        failure_threshold = 10
        period_seconds    = 10
        tcp_socket { port = 8080 }
      }
    }
  }
  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }
  # The protected site workflow owns image releases; Cloud Run assigns revision
  # names. Infrastructure owns the service boundary and must not roll a newer
  # release back to its bootstrap.
  lifecycle {
    ignore_changes = [template[0].containers[0].image, client, client_version]
  }
}

resource "google_project_iam_custom_role" "site_release" {
  project     = var.project_id
  role_id     = "feedSiteRelease"
  title       = "Release the static threat feed service"
  permissions = ["run.services.get", "run.services.update"]
}

resource "google_cloud_run_v2_service_iam_member" "publisher" {
  count    = var.image != "" ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.site[0].name
  role     = google_project_iam_custom_role.site_release.id
  member   = "serviceAccount:${var.publisher_service_account_email}"
}

resource "google_service_account_iam_member" "publisher_act_as" {
  service_account_id = "projects/${var.project_id}/serviceAccounts/${var.runtime_service_account_email}"
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${var.publisher_service_account_email}"
}

resource "google_compute_region_network_endpoint_group" "site" {
  count                 = var.image != "" ? 1 : 0
  project               = var.project_id
  name                  = "feed-site-neg-prod"
  region                = var.region
  network_endpoint_type = "SERVERLESS"
  cloud_run { service = google_cloud_run_v2_service.site[0].name }
}

resource "google_compute_backend_service" "site" {
  count                   = var.image != "" ? 1 : 0
  project                 = var.project_id
  name                    = "feed-site-prod"
  protocol                = "HTTPS"
  load_balancing_scheme   = "EXTERNAL_MANAGED"
  timeout_sec             = 30
  security_policy         = var.security_policy_id
  enable_cdn              = true
  custom_response_headers = ["Access-Control-Allow-Origin: *"]
  cdn_policy {
    cache_mode = "USE_ORIGIN_HEADERS"
    cache_key_policy {
      include_host         = true
      include_protocol     = true
      include_query_string = true
    }
  }
  backend { group = google_compute_region_network_endpoint_group.site[0].id }
  log_config {
    enable      = true
    sample_rate = 0.1
  }
}

output "backend_service_id" { value = try(google_compute_backend_service.site[0].id, "") }
output "certificate_map" { value = "//certificatemanager.googleapis.com/${google_certificate_manager_certificate_map.feed.id}" }
output "dns_authorizations" {
  value = { for host, auth in google_certificate_manager_dns_authorization.hosts : host => auth.dns_resource_record[0] }
}
