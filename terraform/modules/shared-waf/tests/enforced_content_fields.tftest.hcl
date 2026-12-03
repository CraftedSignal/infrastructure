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
  app_recaptcha_enforcement_preview = false
  feed_recaptcha_score_threshold    = 0.5
  app_waf_preview                   = false
  feed_waf_preview                  = false
  app_login_rate_limit_count        = 120
  app_auth_page_rate_limit_count    = 300
  app_signup_rate_limit_count       = 30
  app_reset_rate_limit_count        = 30
  app_global_rate_limit_count       = 1000
  feed_subscribe_rate_limit_count   = 10
  reporting_rate_limit_count        = 60
  downloads_login_rate_limit_count  = 10
}

run "enforced_waf_accepts_security_content_without_route_bypasses" {
  command = plan

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule :
      rule.action != "allow" || rule.priority == 900 || rule.priority > 3020
    ])
    error_message = "A route-wide allow must never terminate application requests before the blocking WAF."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule : rule.priority > 3100
      if rule.action == "throttle" && !strcontains(rule.match[0].expr[0].expression, "reporting.example.com")
    ])
    error_message = "Conforming throttles terminate evaluation; application/notifier WAF checks must run first."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule : !rule.preview
      if contains([3000, 3010, 3020], rule.priority)
    ])
    error_message = "All application WAF groups must block when production enforcement is selected."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule :
      length(rule.preconfigured_waf_config) == 1 && alltrue([
        for exclusion in rule.preconfigured_waf_config[0].exclusion :
        toset([for field in exclusion.request_query_param : field.value]) == toset(["q", "query", "search", "stack", "custom_css", "sigma_source", "custom_query"]) &&
        alltrue([for field in exclusion.request_query_param : field.operator == "EQUALS"])
      ])
      if contains([3000, 3010, 3020], rule.priority)
    ])
    error_message = "Only named security-content parameters may be excluded; do not exempt whole routes, headers, cookies or authentication fields."
  }
}
