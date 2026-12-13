locals {
  # Apply tuned blocking CRS to the envelope, headers and transport. Detection
  # queries and diagnostic strings intentionally contain malicious-looking text;
  # their parsed JSON parameter values are opaque, never executed by this API.
  # Whole-body signatures can still block a report: do not switch to preview or
  # add broad body exclusions to make a corpus pass without separate review.
  waf_rule_sets = {
    1000 = ["sqli-v422-stable", "xss-v422-stable"]
    1010 = ["lfi-v422-stable", "rfi-v422-stable"]
    1020 = ["rce-v422-stable", "protocolattack-v422-stable"]
  }
  allowed_origins_expression = join(" || ", [for origin in local.origins : "request.headers['origin'] == '${origin}'"])
}

resource "google_compute_security_policy" "reporting" {
  count   = local.enabled ? 1 : 0
  project = google_project.reporting.project_id
  name    = local.name
  type    = "CLOUD_ARMOR"
  advanced_options_config {
    json_parsing                 = "STANDARD"
    log_level                    = "NORMAL"
    request_body_inspection_size = "64KB"
  }
  rule {
    priority    = 100
    action      = "deny(403)"
    preview     = false
    description = "Only the exact reporting host, path and supported methods"
    match {
      expr {
        expression = "request.headers['host'] != '${var.report_domain}' || request.path != '/v1/reports' || !(request.method == 'POST' || request.method == 'OPTIONS') || request.query != ''"
      }
    }
  }
  rule {
    priority    = 200
    action      = "deny(403)"
    preview     = false
    description = "Only configured browser origins may report"
    match {
      expr {
        expression = "!has(request.headers['origin']) || !(${local.allowed_origins_expression})"
      }
    }
  }
  rule {
    priority    = 300
    action      = "deny(403)"
    preview     = false
    description = "POST requires a score token and JSON content type"
    match {
      expr {
        expression = "request.method == 'POST' && (!has(request.headers['x-bot-token']) || request.headers['x-bot-token'] == '' || !has(request.headers['content-type']) || !request.headers['content-type'].lower().startsWith('application/json'))"
      }
    }
  }
  dynamic "rule" {
    for_each = local.waf_rule_sets
    content {
      priority    = tonumber(rule.key)
      action      = "deny(403)"
      preview     = false
      description = "Blocking OWASP rules with narrow opaque report field exclusions"
      match {
        expr {
          expression = join(" || ", [for rule_set in rule.value : "evaluatePreconfiguredWaf('${rule_set}', {'sensitivity': 1})"])
        }
      }
      preconfigured_waf_config {
        dynamic "exclusion" {
          for_each = toset(rule.value)
          content {
            target_rule_set = exclusion.value
            request_query_param {
              operator = "EQUALS"
              value    = "query"
            }
            request_query_param {
              operator = "EQUALS"
              value    = "diagnostics"
            }
            request_query_param {
              operator = "STARTS_WITH"
              value    = "diagnostics."
            }
          }
        }
      }
    }
  }
  rule {
    priority    = 2000
    action      = "throttle"
    preview     = false
    description = "Per-IP report rate bound at the edge; no client-supplied IP headers"
    match {
      expr {
        expression = "request.method == 'POST'"
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 10
        interval_sec = 60
      }
    }
  }
  rule {
    priority    = 2147483647
    action      = "allow"
    preview     = false
    description = "Allow only requests surviving blocking rules"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
  depends_on = [google_project_service.reporting]
}

resource "google_compute_region_network_endpoint_group" "collector" {
  count                 = local.enabled ? 1 : 0
  project               = google_project.reporting.project_id
  region                = var.region
  name                  = local.name
  network_endpoint_type = "SERVERLESS"
  cloud_run {
    service = google_cloud_run_v2_service.collector[0].name
  }
}
resource "google_compute_backend_service" "collector" {
  count                 = local.enabled ? 1 : 0
  project               = google_project.reporting.project_id
  name                  = local.name
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  timeout_sec           = 15
  enable_cdn            = false
  security_policy       = google_compute_security_policy.reporting[0].id
  backend {
    group = google_compute_region_network_endpoint_group.collector[0].id
  }
  log_config {
    # Access URLs and verbose WAF matches may contain sensitive input. Use
    # aggregate Cloud Run/LB metrics; accepted reports have their private sink.
    enable = false
  }
}
resource "google_compute_url_map" "collector" {
  count           = local.enabled ? 1 : 0
  project         = google_project.reporting.project_id
  name            = local.name
  default_service = google_compute_backend_service.collector[0].id
}
resource "google_compute_managed_ssl_certificate" "collector" {
  count   = local.enabled ? 1 : 0
  project = google_project.reporting.project_id
  name    = local.name
  managed {
    domains = [var.report_domain]
  }
}
resource "google_compute_ssl_policy" "collector" {
  count           = local.enabled ? 1 : 0
  project         = google_project.reporting.project_id
  name            = local.name
  min_tls_version = "TLS_1_2"
  profile         = "MODERN"
}
resource "google_compute_target_https_proxy" "collector" {
  count            = local.enabled ? 1 : 0
  project          = google_project.reporting.project_id
  name             = local.name
  url_map          = google_compute_url_map.collector[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.collector[0].id]
  ssl_policy       = google_compute_ssl_policy.collector[0].id
}
resource "google_compute_global_address" "collector" {
  count   = local.enabled ? 1 : 0
  project = google_project.reporting.project_id
  name    = local.name
}
resource "google_compute_global_forwarding_rule" "collector" {
  count                 = local.enabled ? 1 : 0
  project               = google_project.reporting.project_id
  name                  = local.name
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_address            = google_compute_global_address.collector[0].address
  target                = google_compute_target_https_proxy.collector[0].id
  port_range            = "443"
}
resource "cloudflare_dns_record" "reports" {
  count                   = local.enabled ? 1 : 0
  zone_id                 = var.cloudflare_zone_id
  name                    = var.report_domain
  type                    = "A"
  content                 = google_compute_global_address.collector[0].address
  ttl                     = 300
  proxied                 = false
  include_shadow_metadata = false
}
