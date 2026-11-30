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

run "quota_migration_omits_only_endpoint_throttles" {
  command = apply

  variables {
    enable_endpoint_throttles = false
  }

  assert {
    condition = length([
      for rule in google_compute_security_policy.shared.rule : rule
      if contains([4000, 4100, 4200, 4300, 4500, 4600], rule.priority)
    ]) == 0
    error_message = "The quota migration stage must not add any moved endpoint throttle priority."
  }

  assert {
    condition = alltrue([
      for priority in [1600, 9000] : one([
        for rule in google_compute_security_policy.shared.rule : rule.action == "throttle"
        if rule.priority == priority
      ])
    ])
    error_message = "Reporting ingest and the global application throttle must remain active during migration."
  }

  assert {
    condition = length([
      for rule in google_compute_security_policy.shared.rule : rule
      if contains([1500, 1900, 2000, 2100, 2200, 2500], rule.priority)
    ]) == 0
    error_message = "Legacy throttle priorities and the route-wide allow must remain removed."
  }

  assert {
    condition = alltrue([
      for priority in [3000, 3010, 3020, 3100] : one([
        for rule in google_compute_security_policy.shared.rule : rule.action == "deny(403)" && !rule.preview
        if rule.priority == priority
      ])
    ])
    error_message = "All application and notifier blocking WAF checks must remain enforced during migration."
  }

  assert {
    condition     = length(google_compute_security_policy.shared.rule) == 15
    error_message = "The first stage must leave exactly six rule slots for the final endpoint throttles."
  }
}

run "endpoint_throttles_default_to_final_ordered_configuration" {
  command = apply

  assert {
    condition = length([
      for rule in google_compute_security_policy.shared.rule : rule
      if rule.action == "throttle" && contains([4000, 4100, 4200, 4300, 4500, 4600], rule.priority)
    ]) == 6
    error_message = "The default final configuration must restore every endpoint throttle after the WAF rules."
  }

  assert {
    condition     = length(google_compute_security_policy.shared.rule) == 21
    error_message = "The final policy must retain the compact configuration: twenty advanced rules and the default rule."
  }
}
