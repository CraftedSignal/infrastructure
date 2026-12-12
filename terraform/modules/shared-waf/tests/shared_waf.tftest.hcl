mock_provider "google" {
  override_during = plan
}

variables {
  project_id                        = "craftedsignal-test"
  environment                       = "prod"
  app_domain                        = "app.example.com"
  feed_domain                       = "notify.example.com"
  feed_site_origin                  = "https://feed.example.com"
  reporting_domain                  = "reporting.example.com"
  enable_downloads                  = true
  downloads_domain                  = "downloads.example.com"
  app_recaptcha_score_threshold     = 0.3
  app_recaptcha_enforcement_preview = true
  feed_recaptcha_score_threshold    = 0.5
  app_waf_preview                   = true
  app_waf_enforced_priorities       = [3010]
  feed_waf_preview                  = false
  app_login_rate_limit_count        = 20
  app_auth_page_rate_limit_count    = 30
  app_signup_rate_limit_count       = 5
  app_reset_rate_limit_count        = 5
  app_global_rate_limit_count       = 1000
  feed_subscribe_rate_limit_count   = 10
  reporting_rate_limit_count        = 60
  downloads_login_rate_limit_count  = 10
}

run "shared_policy_is_scoped_and_compact" {
  command = apply

  assert {
    condition     = length(distinct([for rule in google_compute_security_policy.shared.rule : rule.priority])) == length(google_compute_security_policy.shared.rule)
    error_message = "Every shared-policy rule must have a unique priority."
  }

  assert {
    condition = alltrue([
      for expected_path in ["/auth/login", "/auth/register", "/auth/forgot-password"] :
      strcontains(join(" ", [for rule in google_compute_security_policy.shared.rule : rule.match[0].expr[0].expression if contains([4100, 4200, 4300], rule.priority)]), expected_path)
    ])
    error_message = "Application auth POST limits must match the deployed /auth/* routes."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule :
      rule.action == "throttle" && strcontains(rule.match[0].expr[0].expression, "/auth/") && strcontains(rule.match[0].expr[0].expression, "request.method == 'GET'")
      if rule.priority == 4000
    ])
    error_message = "Public auth GETs that touch storage must have a Cloud Armor rate limit."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule :
      strcontains(rule.match[0].expr[0].expression, "request.path.startsWith('/auth/')") &&
      !strcontains(rule.match[0].expr[0].expression, "request.path.matches(")
      if rule.priority == 4000
    ])
    error_message = "Cloud Armor must rate-limit all public auth GET paths without relying on unsupported regex groups."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule :
      rule.action == "deny(403)" && strcontains(rule.match[0].expr[0].expression, "!")
      if rule.priority == 10000
    ])
    error_message = "Unknown Host headers, including direct-IP requests, must be denied."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule :
      strcontains(rule.match[0].expr[0].expression, "request.headers['host']")
      if rule.priority < 2147483647
    ])
    error_message = "Every non-default rule must be scoped to a service host."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule : rule.preview
      if contains([3000, 3020], rule.priority)
    ])
    error_message = "Application WAF groups not explicitly promoted must remain in preview."
  }

  assert {
    condition = !one([
      for rule in google_compute_security_policy.shared.rule : rule.preview
      if rule.priority == 3010
    ])
    error_message = "The explicitly promoted application file-inclusion WAF group must be enforced."
  }

  assert {
    condition = !one([
      for rule in google_compute_security_policy.shared.rule : rule.preview
      if rule.priority == 3100
    ])
    error_message = "The notifier WAF must remain enforced during consolidation."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule : alltrue([
        rule.action == "deny(404)",
        strcontains(rule.match[0].expr[0].expression, "request.path.matches("),
        strcontains(rule.match[0].expr[0].expression, "healthz"),
        strcontains(rule.match[0].expr[0].expression, "subscribe"),
        strcontains(rule.match[0].expr[0].expression, "verify"),
        strcontains(rule.match[0].expr[0].expression, "unsubscribe"),
        strcontains(rule.match[0].expr[0].expression, "dispatch"),
        strcontains(rule.match[0].expr[0].expression, "flush-pending"),
      ])
      if rule.priority == 1200
    ])
    error_message = "The notifier must deny unknown routes at the edge while retaining every supported path."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule : alltrue([
        rule.action == "deny(404)",
        strcontains(rule.match[0].expr[0].expression, "request.headers['host'] == 'reporting.example.com' && !(${local.reporting_allowed_path})"),
        strcontains(rule.match[0].expr[0].expression, "request.headers['host'] == 'downloads.example.com' && !(${local.downloads_allowed_path})"),
      ])
      if rule.priority == 1210
    ])
    error_message = "Reporting and the download gate must each deny unknown routes at the edge, scoped to their own host."
  }

  assert {
    condition = alltrue([
      for path in [
        "/", "/healthz", "/login", "/logout", "/assets/app.css", "/assets/fonts/inter.woff2",
        "/download/v1.4.0/craftedsignal-linux-amd64.tar.gz",
      ] : can(regex(regex("'([^']+)'", local.downloads_allowed_path)[0], path))
    ])
    error_message = "The download-gate route allowlist must admit every route the service serves."
  }

  assert {
    condition = alltrue([
      for path in [
        "/.env", "/.git/config", "/admin", "/login/x", "/assets/", "/download", "/download/v1.4.0",
        "/download/v1.4.0/a/b", "/healthz/x",
      ] : !can(regex(regex("'([^']+)'", local.downloads_allowed_path)[0], path))
    ])
    error_message = "The download-gate route allowlist must reject scanner probes and partial download paths."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule :
      strcontains(rule.match[0].expr[0].expression, "request.headers['host'] == 'downloads.example.com'")
      if rule.priority == 10000
    ])
    error_message = "The unknown-host deny must admit the download-gate host."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule : alltrue([
        rule.action == "throttle",
        rule.match[0].expr[0].expression == "request.headers['host'] == 'downloads.example.com' && request.path == '/login' && request.method == 'POST'",
        rule.rate_limit_options[0].enforce_on_key == "IP",
        rule.rate_limit_options[0].exceed_action == "deny(429)",
        rule.rate_limit_options[0].rate_limit_threshold[0].count == 10,
        rule.rate_limit_options[0].rate_limit_threshold[0].interval_sec == 60,
      ])
      if rule.priority == 4600
    ])
    error_message = "Download-gate sign-in POSTs must have a per-IP Cloud Armor rate limit scoped to their own host."
  }

  assert {
    condition = alltrue([
      for rule_set in ["sqli-v422-stable", "xss-v422-stable", "lfi-v422-stable", "rce-v422-stable"] :
      strcontains(join(" ", [for rule in google_compute_security_policy.shared.rule : rule.match[0].expr[0].expression if rule.priority == 3100]), rule_set)
    ])
    error_message = "The compact notifier WAF rule must retain all four enforced managed rulesets."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule :
      strcontains(rule.match[0].expr[0].expression, "!has(request.headers['x-recaptcha-token'])")
      if rule.priority == 1100
    ])
    error_message = "The notifier must reject an absent reCAPTCHA header, not only an explicitly empty one."
  }

  assert {
    condition     = length([for rule in google_compute_security_policy.shared.rule : rule if length(rule.match[0].expr) > 0]) <= 20
    error_message = "The shared policy must remain within the 20 advanced-rules-per-policy quota."
  }

  assert {
    condition = alltrue([
      google_recaptcha_enterprise_key.app.waf_settings[0].waf_service == "CA",
      google_recaptcha_enterprise_key.app.waf_settings[0].waf_feature == "SESSION_TOKEN",
      google_recaptcha_enterprise_key.app.web_settings[0].integration_type == "SCORE",
      !google_recaptcha_enterprise_key.app.web_settings[0].allow_all_domains,
      contains(google_recaptcha_enterprise_key.app.web_settings[0].allowed_domains, var.app_domain),
      google_recaptcha_enterprise_key.app_challenge.waf_settings[0].waf_service == "CA",
      google_recaptcha_enterprise_key.app_challenge.waf_settings[0].waf_feature == "CHALLENGE_PAGE",
      google_recaptcha_enterprise_key.app_challenge.web_settings[0].integration_type == "INVISIBLE",
      google_compute_security_policy.shared.recaptcha_options_config[0].redirect_site_key == google_recaptcha_enterprise_key.app_challenge.name,
    ])
    error_message = "Session-token evaluation and manual challenges must use their respective Cloud Armor key types."
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule : alltrue([
        rule.action == "deny(403)",
        tobool(rule.preview),
        strcontains(rule.match[0].expr[0].expression, local.app_host),
        strcontains(rule.match[0].expr[0].expression, "request.method == 'POST'"),
        strcontains(rule.match[0].expr[0].expression, "(!token.recaptcha_session.valid || token.recaptcha_session.score < 0.3)"),
        one(rule.match[0].expr_options[0].recaptcha_options[0].session_token_site_keys) == google_recaptcha_enterprise_key.app.name,
      ])
      if rule.priority == 1000
    ])
    error_message = "Credential protection must preview a host-scoped POST deny for missing, invalid, or low-score session tokens from the application key."
  }

  assert {
    condition     = strcontains(local.app_credential_post, "request.path.urlDecode().matches(")
    error_message = "The credential route allowlist must URL-decode paths before matching the application's routed endpoints."
  }

  assert {
    condition = alltrue([
      for path in [
        "/auth/login", "/auth/register", "/auth/forgot-password", "/auth/reset-password", "/auth/check-method",
        "/auth/passkey/begin", "/auth/passkey/finish", "/auth/passkey/discoverable/begin", "/auth/passkey/discoverable/finish", "/auth/oidc/begin",
      ] : can(regex(regex("'([^']+)'", local.app_credential_post)[0], path))
    ])
    error_message = "The credential matcher must protect every browser credential and discovery POST."
  }

  assert {
    condition = alltrue([
      for path in [
        "/auth/oidc/callback", "/auth/oidc/launch/11111111-1111-4111-8111-111111111111",
        "/api/v1/detections/import", "/api/health", "/health/live", "/settings/passkeys/register/begin", "/auth/logout",
      ] : !can(regex(regex("'([^']+)'", local.app_credential_post)[0], path))
    ])
    error_message = "Session-token enforcement must exclude SSO return/company launches, authenticated APIs, health checks, and signed-in account operations."
  }

  assert {
    condition = alltrue([
      for rule_set in ["sqli-v422-stable", "xss-v422-stable", "lfi-v422-stable", "rfi-v422-stable", "rce-v422-stable", "protocolattack-v422-stable", "cve-canary"] :
      strcontains(join(" ", [for rule in google_compute_security_policy.shared.rule : rule.match[0].expr[0].expression if contains([3000, 3010, 3020], rule.priority)]), rule_set)
    ])
    error_message = "Staged enforcement must retain every configured application WAF ruleset."
  }

  assert {
    condition = alltrue([
      output.security_policy_name == google_compute_security_policy.shared.name,
      output.app_recaptcha_site_key == google_recaptcha_enterprise_key.app.name,
      output.feed_recaptcha_site_key == google_recaptcha_enterprise_key.notifier.name,
    ])
    error_message = "The module must export the shared policy and both retained reCAPTCHA keys."
  }
}

run "credential_protection_can_be_enforced" {
  command = apply

  variables {
    app_recaptcha_enforcement_preview = false
  }

  assert {
    condition = one([
      for rule in google_compute_security_policy.shared.rule :
      rule.action == "deny(403)" && !tobool(rule.preview)
      if rule.priority == 1000
    ])
    error_message = "Promoting credential protection must enforce the existing deny rule at priority 1000."
  }
}

run "disabled_downloads_preserves_existing_host_and_path_rules" {
  command = plan
  variables { enable_downloads = false }
  assert {
    condition = alltrue([
      length([for rule in google_compute_security_policy.shared.rule : rule if rule.priority == 4600]) == 0,
      one([for rule in google_compute_security_policy.shared.rule : rule.match[0].expr[0].expression if rule.priority == 1210]) == "request.headers['host'] == 'reporting.example.com' && !(request.path.matches('^/(?:healthz|logs)$'))",
      !strcontains(one([for rule in google_compute_security_policy.shared.rule : rule.match[0].expr[0].expression if rule.priority == 10000]), "downloads.example.com"),
    ])
    error_message = "The disabled download gate must not add a throttle or alter the existing host and reporting-path boundary."
  }
}

run "static_feed_host_is_read_only_without_notifier_route_restrictions" {
  command = plan
  variables {
    static_site_domain = "feed.example.com"
    enable_downloads   = false
  }
  assert {
    condition     = one([for rule in google_compute_security_policy.shared.rule : strcontains(rule.match[0].expr[0].expression, "request.headers['host'] == 'feed.example.com'") if rule.priority == 10000])
    error_message = "The known static feed hostname must pass the unknown-host boundary."
  }
  assert {
    condition     = one([for rule in google_compute_security_policy.shared.rule : rule.action == "deny(403)" && !rule.preview && rule.match[0].expr[0].expression == "request.headers['host'] == 'feed.example.com' && !(request.method == 'GET' || request.method == 'HEAD')" if rule.priority == 1220])
    error_message = "The static feed host must reject writes while retaining its full static path tree."
  }
  assert {
    condition     = length([for rule in google_compute_security_policy.shared.rule : rule if length(rule.match[0].expr) > 0]) <= 20
    error_message = "Production static hosting must remain within the 20 advanced-rule quota."
  }
}
