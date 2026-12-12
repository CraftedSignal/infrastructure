# gcp-infrastructure/terraform/modules/feed-notifier/lb.tf
#
# Optional Global External HTTPS Load Balancer in front of Cloud Run.
# Created when `var.domain` is non-empty. Provides:
#   - Cloud Armor WAF (L7 OWASP top-10 rules + adaptive L7 DDoS)
#   - reCAPTCHA Enterprise score-based bot blocking
#   - Per-IP rate limiting on the subscribe endpoint
#   - Google-managed SSL cert
#
# DNS: point an A record for `var.domain` at the output
# `feed_notifier_global_ip`. Cert provisioning waits on the DNS being
# resolvable, so first apply will leave the cert in PROVISIONING for a
# few minutes — that's expected.

locals {
  use_lb               = var.domain != ""
  create_recaptcha_key = local.use_lb && var.external_recaptcha_site_key == ""
  create_waf_policy    = local.use_lb && (var.shared_security_policy_id == "" || var.retain_legacy_waf_policy)
  recaptcha_site_key   = var.external_recaptcha_site_key != "" ? var.external_recaptcha_site_key : try(google_recaptcha_enterprise_key.notifier[0].name, "")
  security_policy_id   = var.shared_security_policy_id != "" ? var.shared_security_policy_id : try(google_compute_security_policy.notifier[0].id, "")

  # Token-authenticated service endpoints should reach the app so auth can
  # fail closed there. Running body-inspection WAF rules first can false-positive
  # on scheduler payloads before the app sees the dispatch token header.
  notifier_public_waf_expr = "!(request.method == 'POST' && (request.path == '/dispatch' || request.path == '/flush-pending'))"
}

# --- API Enablement ------------------------------------------------------

resource "google_project_service" "compute" {
  count              = local.use_lb ? 1 : 0
  project            = var.project_id
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "recaptcha" {
  count              = local.use_lb ? 1 : 0
  project            = var.project_id
  service            = "recaptchaenterprise.googleapis.com"
  disable_on_destroy = false
}

# --- reCAPTCHA Enterprise key for the notifier domain ------------------

resource "google_recaptcha_enterprise_key" "notifier" {
  count        = local.create_recaptcha_key ? 1 : 0
  project      = var.project_id
  display_name = "feed-notifier-${var.environment}"

  web_settings {
    integration_type  = "SCORE"
    allow_all_domains = false
    # Allow both the notifier host (where the LB enforces tokens) and
    # the static-site host (where the form actually loads). Without the
    # static-site host, grecaptcha.enterprise.execute() rejects with
    # "wrong sitekey" because the script's window.origin doesn't match
    # the key's allowlist.
    allowed_domains = compact([
      var.domain,
      trimprefix(trimprefix(var.site_origin, "https://"), "http://"),
    ])
  }

  depends_on = [google_project_service.recaptcha]
}

# --- Cloud Armor WAF policy --------------------------------------------

resource "google_compute_security_policy" "notifier" {
  count       = local.create_waf_policy ? 1 : 0
  project     = var.project_id
  name        = "feed-notifier-waf-${var.environment}"
  description = "WAF + bot scoring + rate limit for the public threat-feed notifier."
  type        = "CLOUD_ARMOR"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  recaptcha_options_config {
    redirect_site_key = local.recaptcha_site_key
  }

  # Allow health checks unconditionally (LB probes Cloud Run).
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

  # Two-rule guard for /subscribe POST. The token check (1000) and the
  # score check (1010) have to be split because Cloud Armor's CEL
  # dialect is quite restricted: `has()`, `in`, and `.size()` on header
  # strings all error out, and `token.recaptcha_action.score < 0.5`
  # itself errors when no valid token is present. An erroring match is
  # treated as "no match," which is why a single combined expression
  # can't reject untokened requests. So:
  #   1000: header-empty check — covers no-token AND invalid-token
  #         cases (Cloud Armor blanks the header value on tokens that
  #         don't validate against the configured site key)
  #   1010: score check — only fires for requests that survive 1000
  #         (header present, token valid), denying low-score bots
  # Other endpoints skip both checks: /dispatch is bearer-authed,
  # /verify and /unsubscribe use opaque tokens emailed to the user.
  rule {
    action      = "deny(403)"
    priority    = 1000
    description = "Block /subscribe POST without reCAPTCHA token header"

    match {
      expr {
        expression = "request.path == '/subscribe' && request.method == 'POST' && request.headers['x-recaptcha-token'] == ''"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1010
    description = "Block low-score reCAPTCHA on /subscribe"

    match {
      expr {
        expression = "request.path == '/subscribe' && request.method == 'POST' && token.recaptcha_action.score < ${var.recaptcha_score_threshold}"
      }
    }
  }

  # Per-IP rate limit on /subscribe — keeps a bored attacker from
  # mass-creating pending subscriptions.
  rule {
    action      = "throttle"
    priority    = 1500
    description = "Rate limit subscription form submissions"

    match {
      expr {
        expression = "request.path == '/subscribe' && request.method == 'POST'"
      }
    }

    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = var.subscribe_rate_limit_rpm
        interval_sec = 60
      }
    }
  }

  # Pre-canned OWASP CRS 4.22 rules.
  rule {
    action      = "deny(403)"
    priority    = 2000
    description = "OWASP: SQL injection"
    match {
      expr {
        expression = "${local.notifier_public_waf_expr} && evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 2010
    description = "OWASP: cross-site scripting"
    match {
      expr {
        expression = "${local.notifier_public_waf_expr} && evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 2020
    description = "OWASP: local file inclusion"
    match {
      expr {
        expression = "${local.notifier_public_waf_expr} && evaluatePreconfiguredWaf('lfi-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 2030
    description = "OWASP: remote code execution"
    match {
      expr {
        expression = "${local.notifier_public_waf_expr} && evaluatePreconfiguredWaf('rce-v422-stable', {'sensitivity': 4})"
      }
    }
  }

  # Default rule (required, lowest priority).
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

# --- Serverless NEG → Cloud Run ----------------------------------------

resource "google_compute_region_network_endpoint_group" "notifier" {
  count                 = local.use_lb ? 1 : 0
  project               = var.project_id
  name                  = "feed-notifier-neg-${var.environment}"
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.notifier.name
  }
}

# --- Backend service ---------------------------------------------------

resource "google_compute_backend_service" "notifier" {
  count                 = local.use_lb ? 1 : 0
  project               = var.project_id
  name                  = "feed-notifier-${var.environment}"
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  timeout_sec           = 30

  backend {
    group = google_compute_region_network_endpoint_group.notifier[0].id
  }

  security_policy = local.security_policy_id

  iap {
    enabled = false
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

# --- URL map (notifier host and independently activated feed paths) ----

resource "google_compute_url_map" "notifier" {
  count           = local.use_lb ? 1 : 0
  project         = var.project_id
  name            = "feed-notifier-${var.environment}"
  default_service = google_compute_backend_service.notifier[0].id
  dynamic "host_rule" {
    for_each = var.site_backend_service_id != "" ? [1] : []
    content {
      hosts        = ["feed.craftedsignal.io"]
      path_matcher = "feed-site"
    }
  }
  dynamic "path_matcher" {
    for_each = var.site_backend_service_id != "" ? [1] : []
    content {
      name            = "feed-site"
      default_service = var.site_backend_service_id
      # Website publication acknowledgment follows the actual HTML default.
      # Permanent API/STIX paths survive a later website-default rollback.
      dynamic "path_rule" {
        for_each = var.reader_api_enabled ? [1] : []
        content {
          paths   = ["/api/v1/releases/latest", "/api/v1/snapshots/*", "/stix.json", "/stix", "/stix/*"]
          service = var.reader_backend_service_id
        }
      }
    }
  }
}

# --- Managed SSL cert --------------------------------------------------

resource "google_compute_managed_ssl_certificate" "notifier" {
  count   = local.use_lb ? 1 : 0
  project = var.project_id
  name    = "feed-notifier-${var.environment}"

  managed {
    domains = [var.domain]
  }
}

# --- HTTPS target proxy + global IP + forwarding rule ------------------

resource "google_compute_target_https_proxy" "notifier" {
  count            = local.use_lb ? 1 : 0
  project          = var.project_id
  name             = "feed-notifier-${var.environment}"
  url_map          = google_compute_url_map.notifier[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.notifier[0].id]
  certificate_map  = var.certificate_map != "" ? var.certificate_map : null
  ssl_policy       = var.ssl_policy_id != "" ? var.ssl_policy_id : null
}

resource "google_compute_global_address" "notifier" {
  count   = local.use_lb ? 1 : 0
  project = var.project_id
  name    = "feed-notifier-${var.environment}"
}

resource "google_compute_global_forwarding_rule" "notifier" {
  count                 = local.use_lb ? 1 : 0
  project               = var.project_id
  name                  = "feed-notifier-${var.environment}"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  target                = google_compute_target_https_proxy.notifier[0].id
  ip_address            = google_compute_global_address.notifier[0].address
  port_range            = "443"
}

# Restore plain HTTP availability after moving the site off Pages. This
# listener only redirects; the existing HTTPS routing and backends stay intact.
# Omitting host/path overrides and retaining the query preserves canonical URLs.
resource "google_compute_url_map" "site_http_redirect" {
  count   = local.use_lb && var.site_backend_service_id != "" ? 1 : 0
  project = var.project_id
  name    = "feed-site-http-redirect-${var.environment}"

  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = false
  }
}

resource "google_compute_target_http_proxy" "site_redirect" {
  count   = local.use_lb && var.site_backend_service_id != "" ? 1 : 0
  project = var.project_id
  name    = "feed-site-http-redirect-${var.environment}"
  url_map = google_compute_url_map.site_http_redirect[0].id
}

resource "google_compute_global_forwarding_rule" "site_http_redirect" {
  count                 = local.use_lb && var.site_backend_service_id != "" ? 1 : 0
  project               = var.project_id
  name                  = "feed-site-http-redirect-${var.environment}"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  target                = google_compute_target_http_proxy.site_redirect[0].id
  ip_address            = google_compute_global_address.notifier[0].address
  port_range            = "80"
}

# NOTE: When fronted by a serverless NEG the LB authenticates calls into
# Cloud Run as Google's internal proxy identity — no allUsers binding is
# required (and org policy blocks it anyway). Leaving Cloud Run with
# default `roles/run.invoker` membership keeps the *.run.app URL closed
# while the LB front continues to reach the service.

# Expose the planned route contract for promotion/rollback verification.
output "feed_host_routing" {
  value = try({
    default_service = one(google_compute_url_map.notifier[0].path_matcher).default_service
    path_rules = [for rule in one(google_compute_url_map.notifier[0].path_matcher).path_rule : {
      paths   = rule.paths
      service = rule.service
    }]
  }, null)
}
