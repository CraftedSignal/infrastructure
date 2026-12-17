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

# The temporary parameter value exemption can fail in these ways:
#   1. it is on without the caller asking (the run above keeps the default off);
#   2. it stops a rule group from blocking;
#   3. it widens to headers, cookies or the request URI;
#   4. it drops the named fields, so that turning it off exempts nothing;
#   5. EQUALS_ANY carries a value, which the API rejects at apply;
#   6. it reaches the rule groups of another host.
run "parameter_value_exemption_stays_within_parameter_values" {
  command = plan

  variables {
    app_waf_exclude_all_parameter_values = true
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule : !rule.preview && rule.action == "deny(403)"
      if contains([3000, 3010, 3020], rule.priority)
    ])
    error_message = "The parameter value exemption must not stop the application WAF groups from blocking."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule :
      length(rule.preconfigured_waf_config) == 1 && alltrue([
        for exclusion in rule.preconfigured_waf_config[0].exclusion :
        toset([for field in exclusion.request_query_param : field.value if field.operator == "EQUALS"]) == toset(["q", "query", "search", "stack", "custom_css", "sigma_source", "custom_query"]) &&
        length([for field in exclusion.request_query_param : field if field.operator == "EQUALS_ANY"]) == 1 &&
        alltrue([for field in exclusion.request_query_param : field.value == null if field.operator == "EQUALS_ANY"]) &&
        alltrue([for field in exclusion.request_query_param : contains(["EQUALS", "EQUALS_ANY"], field.operator)]) &&
        length(exclusion.request_header) == 0 && length(exclusion.request_cookie) == 0 && length(exclusion.request_uri) == 0
      ])
      if contains([3000, 3010, 3020], rule.priority)
    ])
    error_message = "The exemption covers parameter values only: keep the named fields, add one EQUALS_ANY without a value, and leave headers, cookies and the URI inspected."
  }

  assert {
    condition = alltrue([
      for rule in google_compute_security_policy.shared.rule :
      alltrue([for config in rule.preconfigured_waf_config : length(config.exclusion) == 0])
      if !contains([3000, 3010, 3020], rule.priority)
    ])
    error_message = "Only the application WAF groups may carry exclusions."
  }
}
