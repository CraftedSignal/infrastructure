locals {
  static_site_host       = "request.headers['host'] == '${var.static_site_domain}'"
  app_host               = "request.headers['host'] == '${var.app_domain}'"
  feed_host              = "request.headers['host'] == '${var.feed_domain}'"
  reporting_host         = "request.headers['host'] == '${var.reporting_domain}'"
  downloads_host         = "request.headers['host'] == '${var.downloads_domain}'"
  allowed_service_hosts  = concat([local.app_host, local.feed_host, local.reporting_host], var.enable_downloads ? [local.downloads_host] : [], var.static_site_domain != "" ? [local.static_site_host] : [])
  feed_public            = "!(request.method == 'POST' && (request.path == '/dispatch' || request.path == '/flush-pending'))"
  reporting_allowed_path = "request.path.matches('^/(?:healthz|logs)$')"
  feed_allowed_path      = "request.path.matches('^/(?:healthz|subscribe|verify|unsubscribe|dispatch|flush-pending)$')"

  # The download gate serves its index at /, sign-in and sign-out, embedded
  # assets and /download/{tag}/{name} (CraftedSignal/downloads pkg/web/router.go).
  downloads_allowed_path = "request.path.matches('^/(?:healthz|login|logout|assets/.+|download/[^/]+/[^/]+)?$')"

  # Unauthenticated credential/ceremony POSTs submitted from our own auth
  # pages, which load the reCAPTCHA session-token script (RE2, no capture
  # groups). Decode paths before matching, as the application's router does.
  # POST /auth/oidc/launch/{id} is deliberately absent: its same-origin
  # confirmation starts company SSO without requiring a credential-page token.
  # The IdP callback and authenticated API clients are outside this allowlist.
  app_credential_post = "request.path.urlDecode().matches('^/auth/(?:login|register|forgot-password|reset-password|check-method|passkey/(?:discoverable/)?(?:begin|finish)|oidc/begin)$')"

  app_waf_rules = {
    # These checks share the same host, action, and preview setting. Pairing
    # their expressions preserves coverage while fitting Cloud Armor's
    # 20-advanced-rules-per-policy quota.
    3000 = ["App OWASP injection attacks", "(evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 1}) || evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 1}))"]
    3010 = ["App OWASP file inclusion", "(evaluatePreconfiguredWaf('lfi-v422-stable', {'sensitivity': 1}) || evaluatePreconfiguredWaf('rfi-v422-stable', {'sensitivity': 1}))"]
    3020 = ["App OWASP remote code execution, protocol attacks, and Log4j", "(evaluatePreconfiguredWaf('rce-v422-stable', {'sensitivity': 1}) || evaluatePreconfiguredWaf('protocolattack-v422-stable', {'sensitivity': 1}) || evaluatePreconfiguredWaf('cve-canary', {'sensitivity': 1}))"]
  }

  feed_waf_rules = {
    3100 = ["Notifier OWASP public request attacks", "(evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 4}) || evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 4}) || evaluatePreconfiguredWaf('lfi-v422-stable', {'sensitivity': 4}) || evaluatePreconfiguredWaf('rce-v422-stable', {'sensitivity': 4}))"]
  }
}

resource "google_recaptcha_enterprise_key" "app" {
  project      = var.project_id
  display_name = "craftedsignal-${var.environment}"

  web_settings {
    integration_type  = "SCORE"
    allow_all_domains = false
    allowed_domains   = [var.app_domain]
  }

  # F19: Cloud Armor only honours session tokens (recaptcha-ca-t cookie,
  # token.recaptcha_session.*) from a key flagged for the CA SESSION_TOKEN
  # feature. Without this the app key minted tokens the edge never evaluated.
  waf_settings {
    waf_service = "CA"
    waf_feature = "SESSION_TOKEN"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Challenge-page key for the GOOGLE_RECAPTCHA redirect action. Cloud Armor
# rejects a SCORE session-token key here, so it needs its own key.
resource "google_recaptcha_enterprise_key" "app_challenge" {
  project      = var.project_id
  display_name = "craftedsignal-challenge-${var.environment}"

  web_settings {
    integration_type  = "INVISIBLE"
    allow_all_domains = true
  }

  waf_settings {
    waf_service = "CA"
    waf_feature = "CHALLENGE_PAGE"
  }
}

resource "google_recaptcha_enterprise_key" "notifier" {
  project      = var.project_id
  display_name = "feed-notifier-${var.environment}"

  web_settings {
    integration_type  = "SCORE"
    allow_all_domains = false
    allowed_domains = compact([
      var.feed_domain,
      trimprefix(trimprefix(var.feed_site_origin, "https://"), "http://"),
    ])
  }
}

resource "google_compute_security_policy" "shared" {
  project     = var.project_id
  name        = "craftedsignal-waf-${var.environment}"
  description = "Host-aware shared WAF for CraftedSignal application, notifier, and error reporting."
  type        = "CLOUD_ARMOR"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  advanced_options_config {
    json_parsing                 = "STANDARD"
    log_level                    = "VERBOSE"
    request_body_inspection_size = "64KB"
  }

  # Redirect (challenge) actions need a CHALLENGE_PAGE key; the SCORE
  # session-token app key is not valid here.
  recaptcha_options_config {
    redirect_site_key = google_recaptcha_enterprise_key.app_challenge.name
  }

  rule {
    action      = "allow"
    priority    = 900
    description = "Allow service health checks"
    match {
      expr {
        expression = "(${local.app_host} && request.path.matches('/health/.*')) || ((${local.feed_host} || ${local.reporting_host}) && request.path == '/healthz')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 950
    description = "Block application debug and pprof endpoints"
    match {
      expr {
        expression = "${local.app_host} && request.path.matches('/debug/.*')"
      }
    }
  }

  # F19: the app's auth pages load reCAPTCHA with waf=session, which keeps a
  # recaptcha-ca-t session-token cookie fresh. Any subexpression using token.*
  # is false when the token is missing or invalid, so "score < threshold"
  # alone never fires for token-less clients: require a valid token too.
  # Scoped to the unauthenticated credential POSTs in local.app_credential_post
  # (signed-in pages do not load the script). One rule rather than separate
  # missing-token and low-score rules: the policy is at its quota of 20
  # advanced rules (SECURITY_POLICY_ADVANCED_RULES_PER_SECURITY_POLICY).
  # The explicit preview switch lets new environments verify token delivery
  # before enforcing this rule.
  rule {
    action      = "deny(403)"
    priority    = 1000
    preview     = var.app_recaptcha_enforcement_preview
    description = "Require a valid reCAPTCHA session token on credential POSTs"
    match {
      expr {
        expression = "${local.app_host} && request.method == 'POST' && ${local.app_credential_post} && (!token.recaptcha_session.valid || token.recaptcha_session.score < ${var.app_recaptcha_score_threshold})"
      }
      expr_options {
        recaptcha_options {
          session_token_site_keys = [google_recaptcha_enterprise_key.app.name]
        }
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1100
    description = "Block notifier subscribe without reCAPTCHA token"
    match {
      expr {
        expression = "${local.feed_host} && request.path == '/subscribe' && request.method == 'POST' && (!has(request.headers['x-recaptcha-token']) || request.headers['x-recaptcha-token'] == '')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1110
    description = "Block low-score notifier reCAPTCHA requests"
    match {
      expr {
        expression = "${local.feed_host} && request.path == '/subscribe' && request.method == 'POST' && token.recaptcha_action.score < ${var.feed_recaptcha_score_threshold}"
      }
      expr_options {
        recaptcha_options {
          action_token_site_keys = [google_recaptcha_enterprise_key.notifier.name]
        }
      }
    }
  }

  # The notifier has a deliberately tiny API surface. Managed WAF signatures
  # do not classify ordinary appliance-login paths as attacks, so reject every
  # unsupported method/path pair before it can invoke Cloud Run.
  rule {
    action      = "deny(404)"
    priority    = 1200
    description = "Block unknown notifier routes at the edge"
    match {
      expr {
        expression = "${local.feed_host} && !(${local.feed_allowed_path})"
      }
    }
  }

  # Reporting ingest exposes only /logs and /healthz, and the download gate only
  # the routes in local.downloads_allowed_path. Reject scanner probes (/.env,
  # /.git/config, ...) at the edge instead of default-allowing them. Both hosts
  # share this rule: the policy has one advanced-rule slot left.
  rule {
    action      = "deny(404)"
    priority    = 1210
    description = var.enable_downloads ? "Block unknown reporting and downloads routes at the edge" : "Block unknown reporting routes at the edge"
    match {
      expr {
        expression = var.enable_downloads ? "(${local.reporting_host} && !(${local.reporting_allowed_path})) || (${local.downloads_host} && !(${local.downloads_allowed_path}))" : "${local.reporting_host} && !(${local.reporting_allowed_path})"
      }
    }
  }

  # Migration stage one omits this new priority so legacy deletions free quota.
  # Stage two must restore enable_endpoint_throttles = true permanently.
  dynamic "rule" {
    for_each = var.enable_endpoint_throttles ? [true] : []
    content {
      action      = "throttle"
      priority    = 4500
      description = "Rate limit notifier subscriptions"
      match {
        expr {
          expression = "${local.feed_host} && request.path == '/subscribe' && request.method == 'POST'"
        }
      }
      rate_limit_options {
        conform_action = "allow"
        exceed_action  = "deny(429)"
        enforce_on_key = "IP"
        rate_limit_threshold {
          count        = var.feed_subscribe_rate_limit_count
          interval_sec = 60
        }
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 1600
    description = "Rate limit reporting ingest"
    match {
      expr {
        expression = "${local.reporting_host} && request.path == '/logs' && request.method == 'POST'"
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = var.reporting_rate_limit_count
        interval_sec = 60
      }
    }
  }

  # Migration stage one omits this new priority so legacy deletions free quota.
  # Stage two must restore enable_endpoint_throttles = true permanently.
  dynamic "rule" {
    for_each = var.enable_endpoint_throttles ? [true] : []
    content {
      action      = "throttle"
      priority    = 4000
      description = "Rate limit public application auth pages"
      match {
        expr {
          # F4: clients showing evidence of being human (exemption or session
          # token) skip the per-IP throttle so a flooded shared NAT cannot lock
          # them out. Token subexpressions are false when absent, hence the "!".
          expression = "${local.app_host} && request.method == 'GET' && request.path.startsWith('/auth/') && !token.recaptcha_exemption.valid && !token.recaptcha_session.valid"
        }
        expr_options {
          recaptcha_options {
            session_token_site_keys = [google_recaptcha_enterprise_key.app.name]
          }
        }
      }
      rate_limit_options {
        conform_action = "allow"
        exceed_action  = "redirect"
        enforce_on_key = "IP"
        exceed_redirect_options {
          type = "GOOGLE_RECAPTCHA"
        }
        rate_limit_threshold {
          count        = var.app_auth_page_rate_limit_count
          interval_sec = 60
        }
      }
    }
  }

  dynamic "rule" {
    for_each = var.enable_endpoint_throttles ? {
      4100 = ["Rate limit application login attempts", "/auth/login", var.app_login_rate_limit_count]
      4200 = ["Rate limit application signup attempts", "/auth/register", var.app_signup_rate_limit_count]
      4300 = ["Rate limit application password resets", "/auth/forgot-password", var.app_reset_rate_limit_count]
    } : {}
    content {
      action      = "throttle"
      priority    = rule.key
      description = rule.value[0]
      match {
        expr {
          expression = "${local.app_host} && request.path == '${rule.value[1]}' && request.method == 'POST'"
        }
      }
      rate_limit_options {
        conform_action = "allow"
        exceed_action  = "deny(429)"
        # F4 follow-up: once rule 1000 is enforced, every request reaching
        # these throttles carries a valid session token and they can key on
        # IP plus the recaptcha-ca-t cookie, so one client behind a shared NAT
        # cannot drain the bucket for everyone else. Not before: until then
        # the cookie is unvalidated (rotating it would dodge the limit) and a
        # missing cookie falls back to key type ALL, one global bucket.
        enforce_on_key = "IP"
        rate_limit_threshold {
          count        = rule.value[2]
          interval_sec = 60
        }
      }
    }
  }

  # The download gate signs license holders in with POST /login and limits
  # attempts itself; the edge only absorbs floods. Gated with the other endpoint
  # throttles so a priority migration at the advanced-rule quota frees this slot
  # too. It takes the policy's twentieth and last advanced-rule slot.
  dynamic "rule" {
    for_each = var.enable_downloads && var.enable_endpoint_throttles ? [true] : []
    content {
      action      = "throttle"
      priority    = 4600
      description = "Rate limit downloads sign-in attempts"
      match {
        expr {
          expression = "${local.downloads_host} && request.path == '/login' && request.method == 'POST'"
        }
      }
      rate_limit_options {
        conform_action = "allow"
        exceed_action  = "deny(429)"
        enforce_on_key = "IP"
        rate_limit_threshold {
          count        = var.downloads_login_rate_limit_count
          interval_sec = 60
        }
      }
    }
  }

  dynamic "rule" {
    for_each = local.app_waf_rules
    content {
      action      = "deny(403)"
      priority    = rule.key
      preview     = var.app_waf_preview && !contains(var.app_waf_enforced_priorities, tonumber(rule.key))
      description = rule.value[0]
      # Security detection/query content intentionally contains attack strings.
      # Exclude only these parsed parameters; every other field on the same
      # request remains inspected. This also covers parsed JSON/form bodies.
      dynamic "preconfigured_waf_config" {
        for_each = [true]
        content {
          dynamic "exclusion" {
            for_each = rule.key == "3000" ? toset(["sqli-v422-stable", "xss-v422-stable"]) : (rule.key == "3010" ? toset(["lfi-v422-stable", "rfi-v422-stable"]) : toset(["rce-v422-stable", "protocolattack-v422-stable", "cve-canary"]))
            content {
              target_rule_set = exclusion.value
              dynamic "request_query_param" {
                for_each = toset(["q", "query", "search", "stack", "custom_css", "sigma_source", "custom_query"])
                content {
                  operator = "EQUALS"
                  value    = request_query_param.value
                }
              }
              # Temporary: every parsed parameter value. The named fields stay,
              # so turning this off restores the reviewed list.
              dynamic "request_query_param" {
                for_each = var.app_waf_exclude_all_parameter_values ? [true] : []
                content {
                  operator = "EQUALS_ANY"
                }
              }
            }
          }
        }
      }
      match {
        expr {
          expression = "${local.app_host} && ${rule.value[1]}"
        }
      }
    }
  }

  dynamic "rule" {
    for_each = local.feed_waf_rules
    content {
      action      = "deny(403)"
      priority    = rule.key
      preview     = var.feed_waf_preview
      description = rule.value[0]
      match {
        expr {
          expression = "${local.feed_host} && ${local.feed_public} && ${rule.value[1]}"
        }
      }
    }
  }

  # Production has one advanced-rule slot remaining; the static backend
  # exposes its complete path tree but never accepts write methods.
  dynamic "rule" {
    for_each = var.static_site_domain != "" ? [1] : []
    content {
      action      = "deny(403)"
      priority    = 1220
      preview     = false
      description = "Static feed site accepts only GET and HEAD"
      match {
        expr {
          expression = "${local.static_site_host} && !(request.method == 'GET' || request.method == 'HEAD')"
        }
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 10000
    description = "Block unknown hosts and direct-IP requests"
    match {
      expr {
        expression = "!(${join(" || ", local.allowed_service_hosts)})"
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 9000
    description = "Global application rate limit per IP"
    match {
      expr {
        expression = local.app_host
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = var.app_global_rate_limit_count
        interval_sec = 60
      }
    }
  }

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
}
