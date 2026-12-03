# terraform/modules/downloads/lb.tf
#
# Global External HTTPS Load Balancer in front of Cloud Run, created with the
# service once an image is pinned. Provides:
#   - the shared host-aware Cloud Armor policy (modules/shared-waf)
#   - Google-managed SSL cert
#
# DNS: point an A record for `var.domain` at the output `load_balancer_ip`.
# Cert provisioning waits on the DNS being resolvable, so the first apply
# leaves the cert in PROVISIONING for a few minutes; that's expected.

# --- API Enablement ------------------------------------------------------

resource "google_project_service" "compute" {
  count              = local.deploy_service ? 1 : 0
  project            = var.project_id
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

# --- Serverless NEG → Cloud Run ----------------------------------------

resource "google_compute_region_network_endpoint_group" "downloads" {
  count                 = local.deploy_service ? 1 : 0
  project               = var.project_id
  name                  = "downloads-neg-${var.environment}"
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.downloads[0].name
  }

  depends_on = [google_project_service.compute]
}

# --- Backend service ---------------------------------------------------

resource "google_compute_backend_service" "downloads" {
  count                 = local.deploy_service ? 1 : 0
  project               = var.project_id
  name                  = "downloads-${var.environment}"
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  # Keep in step with the Cloud Run request timeout: downloads run for minutes.
  timeout_sec = var.request_timeout_seconds

  backend {
    group = google_compute_region_network_endpoint_group.downloads[0].id
  }

  security_policy = var.security_policy_id

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

# --- URL map (single backend, all paths) -------------------------------

resource "google_compute_url_map" "downloads" {
  count           = local.deploy_service ? 1 : 0
  project         = var.project_id
  name            = "downloads-${var.environment}"
  default_service = google_compute_backend_service.downloads[0].id
}

# --- Managed SSL cert --------------------------------------------------

resource "google_compute_managed_ssl_certificate" "downloads" {
  count   = local.deploy_service ? 1 : 0
  project = var.project_id
  name    = "downloads-${var.environment}"

  managed {
    domains = [var.domain]
  }
}

# --- HTTPS target proxy + global IP + forwarding rule ------------------

resource "google_compute_target_https_proxy" "downloads" {
  count            = local.deploy_service ? 1 : 0
  project          = var.project_id
  name             = "downloads-${var.environment}"
  url_map          = google_compute_url_map.downloads[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.downloads[0].id]
  ssl_policy       = var.ssl_policy_id != "" ? var.ssl_policy_id : null
}

resource "google_compute_global_address" "downloads" {
  count   = local.deploy_service ? 1 : 0
  project = var.project_id
  name    = "downloads-${var.environment}"

  depends_on = [google_project_service.compute]
}

resource "google_compute_global_forwarding_rule" "downloads" {
  count                 = local.deploy_service ? 1 : 0
  project               = var.project_id
  name                  = "downloads-${var.environment}"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  target                = google_compute_target_https_proxy.downloads[0].id
  ip_address            = google_compute_global_address.downloads[0].address
  port_range            = "443"
}
