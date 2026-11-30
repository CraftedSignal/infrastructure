mock_provider "google" {
  override_during = plan
}

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-prod"
  slack_token          = "test-token"
  slack_token_revision = "1"
  notification_channels = [
    "projects/craftedsignal-test/notificationChannels/existing",
  ]
}

run "blocked_waf_scans_are_observable_without_paging" {
  command = plan

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.auth_failures.filter, "jsonPayload.msg"),
      strcontains(google_logging_metric.auth_failures.filter, "login attempt failed"),
      strcontains(google_logging_metric.auth_failures.filter, "OIDC sign-in rejected: user not found"),
      !strcontains(google_logging_metric.auth_failures.filter, "textPayload"),
    ])
    error_message = "Authentication failures must match the application's structured slog messages."
  }

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.warning_burst.filter, "jsonPayload.level"),
      strcontains(google_logging_metric.cloud_armor_blocks.filter, "http_load_balancer"),
      strcontains(google_logging_metric.cloud_armor_blocks.filter, "enforcedSecurityPolicy.outcome"),
    ])
    error_message = "Structured application warnings and enforced Cloud Armor blocks must remain observable as metrics."
  }

  assert {
    condition = (
      length(google_monitoring_alert_policy.warning_burst.conditions) == 1 &&
      google_monitoring_alert_policy.warning_burst.conditions[0].condition_threshold[0].threshold_value == var.warning_burst_threshold &&
      google_monitoring_alert_policy.warning_burst.conditions[0].condition_threshold[0].aggregations[0].alignment_period == "300s" &&
      google_monitoring_alert_policy.warning_burst.conditions[0].condition_threshold[0].aggregations[0].per_series_aligner == "ALIGN_SUM" &&
      strcontains(google_monitoring_alert_policy.warning_burst.conditions[0].condition_threshold[0].filter, google_logging_metric.warning_burst.name)
    )
    error_message = "Only structured application warnings should page, using five-minute summed counts."
  }

  assert {
    condition     = length(google_monitoring_alert_policy.warning_burst.alert_strategy[0].notification_rate_limit) == 0
    error_message = "Metric-threshold warning alerts must not set the log-alert-only notification rate limit."
  }

  assert {
    condition     = google_monitoring_alert_policy.warning_burst.conditions[0].condition_threshold[0].duration == "600s"
    error_message = "A five-minute batch must not page: warnings must remain above threshold for ten minutes."
  }

  assert {
    condition     = toset(google_monitoring_alert_policy.warning_burst.alert_strategy[0].notification_prompts) == toset(["OPENED"])
    error_message = "Warning recovery must close the incident without sending another Slack notification."
  }

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.warning_burst.filter, "AND NOT ("),
      strcontains(google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].filter, "incoming claims unsupported:"),
    ])
    error_message = "Expected TI-Bot content decisions must be excluded from both warning counts and error incidents."
  }

  assert {
    condition = alltrue([
      strcontains(local.ti_bot_content_decisions_filter, "quarantined ungrounded brief"),
      strcontains(local.ti_bot_content_decisions_filter, "quarantining repeated grounding finding"),
      strcontains(local.ti_bot_content_decisions_filter, "holding unsupported discovery claim"),
    ])
    error_message = "Terminal grounding decisions and unsupported discovery claims must remain visible in logs without paging as application warning bursts."
  }

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.warning_burst.filter, "AND NOT (${local.ti_bot_content_decisions_filter})"),
      strcontains(google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].filter, "AND NOT (${local.ti_bot_content_decisions_filter})"),
    ])
    error_message = "Warning metrics and error alerts must use the shared content-decision predicate."
  }

  assert {
    condition = alltrue([for error in [
      "merge assessment unavailable; retaining source for retry: merge relevance unavailable: incoming claims unsupported: summary: unsupported impact",
      "update merge assessment unavailable; retaining source for retry: merge relevance unavailable: incoming claims unsupported: active_exploitation: false",
      "claim evidence unsupported: techniques: unsupported mapping",
    ] : can(regex(regex("jsonPayload\\.error=~\"([^\"]+)\"", local.ti_bot_content_decisions_filter)[0], error))])
    error_message = "Both merge and discovery grounding refusals are content decisions, including the production incident examples."
  }

  assert {
    condition = alltrue([for error in [
      "merge assessment unavailable; retaining source for retry: merge relevance unavailable: incoming claims could not be verified: LLM HTTP 503",
      "claim evidence grounding: provider unavailable",
      "database is locked",
      "unexpected failure containing incoming claims unsupported: upstream body",
    ] : !can(regex(regex("jsonPayload\\.error=~\"([^\"]+)\"", local.ti_bot_content_decisions_filter)[0], error))])
    error_message = "Provider and database failures must never be treated as content rejections."
  }
}
