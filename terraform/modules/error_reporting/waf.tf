locals {
  use_lb             = var.domain != ""
  create_waf_policy  = local.use_lb && (var.shared_security_policy_id == "" || var.retain_legacy_waf_policy)
  security_policy_id = var.shared_security_policy_id != "" ? var.shared_security_policy_id : try(google_compute_security_policy.waf[0].id, "")
}

# --- Cloud Armor WAF policy (only when a custom domain is provided) ---------

resource "google_project_service" "compute" {
  count              = local.use_lb ? 1 : 0
  project            = var.project_id
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

resource "google_compute_security_policy" "waf" {
  count       = local.create_waf_policy ? 1 : 0
  project     = var.project_id
  name        = "error-reporting-waf-${var.environment}"
  description = "WAF + rate limit for the CraftedSignal error reporting ingestor."
  type        = "CLOUD_ARMOR"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  # Allow LB health checks.
  rule {
    action      = "allow"
    priority    = 900
    description = "Allow LB health checks"

    match {
      expr {
        expression = "request.path.matches('/healthz')"
      }
    }
  }

  # Per-IP rate limit on the ingest endpoint.
  rule {
    action      = "throttle"
    priority    = 1000
    description = "Rate limit ingest endpoint per IP"

    match {
      expr {
        expression = "request.path == '/logs' && request.method == 'POST'"
      }
    }

    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = var.rate_limit_per_minute
        interval_sec = 60
      }
    }
  }

  # OWASP CRS 4.22 rules in preview to avoid false-positive blocks on encrypted blobs.
  rule {
    action      = "deny(403)"
    priority    = 2000
    preview     = true
    description = "OWASP: SQL injection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 2010
    preview     = true
    description = "OWASP: cross-site scripting"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 2020
    preview     = true
    description = "OWASP: local file inclusion"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('lfi-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 2030
    preview     = true
    description = "OWASP: remote code execution"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('rce-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  # Default allow.
  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default allow"

    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }

  depends_on = [google_project_service.compute]
}

# --- Global HTTPS Load Balancer ---------------------------------------------

resource "google_compute_region_network_endpoint_group" "function" {
  count                 = local.use_lb ? 1 : 0
  project               = var.project_id
  name                  = "error-reporting-neg-${var.environment}"
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.ingest.name
  }
}

resource "google_compute_backend_service" "function" {
  count                 = local.use_lb ? 1 : 0
  project               = var.project_id
  name                  = "error-reporting-${var.environment}"
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  timeout_sec           = 30

  backend {
    group = google_compute_region_network_endpoint_group.function[0].id
  }

  security_policy = local.security_policy_id

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

resource "google_compute_url_map" "function" {
  count           = local.use_lb ? 1 : 0
  project         = var.project_id
  name            = "error-reporting-${var.environment}"
  default_service = google_compute_backend_service.function[0].id
}

resource "google_compute_managed_ssl_certificate" "function" {
  count   = local.use_lb ? 1 : 0
  project = var.project_id
  name    = "error-reporting-${var.environment}"

  managed {
    domains = [var.domain]
  }
}

resource "google_compute_target_https_proxy" "function" {
  count            = local.use_lb ? 1 : 0
  project          = var.project_id
  name             = "error-reporting-${var.environment}"
  url_map          = google_compute_url_map.function[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.function[0].id]
  ssl_policy       = var.ssl_policy_id != "" ? var.ssl_policy_id : null
}

resource "google_compute_global_address" "function" {
  count   = local.use_lb ? 1 : 0
  project = var.project_id
  name    = "error-reporting-${var.environment}"
}

resource "google_compute_global_forwarding_rule" "function" {
  count                 = local.use_lb ? 1 : 0
  project               = var.project_id
  name                  = "error-reporting-${var.environment}"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  target                = google_compute_target_https_proxy.function[0].id
  ip_address            = google_compute_global_address.function[0].address
  port_range            = "443"
}
