mock_provider "google" { override_during = plan }
mock_provider "time" { override_during = plan }

variables {
  project_id                 = "craftedsignal-test"
  region                     = "europe-west1"
  storage_kms_key_id         = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment                = "prod"
  app_domain                 = "app.example.com"
  slack_channel              = "#alerts-test"
  slack_token                = "test-token"
  slack_token_revision       = "1"
  feed_notifier_service_name = "feed-notifier-prod"
  notification_channels      = ["projects/craftedsignal-test/notificationChannels/existing"]
}

run "public_latency_uses_exact_user_route_request_logs" {
  command = plan
  assert {
    condition = (
      strcontains(google_logging_metric.feed_notifier_user_latency[0].filter, "(subscribe|verify|unsubscribe)") &&
      strcontains(google_logging_metric.feed_notifier_user_latency[0].filter, "run.googleapis.com/requests") &&
      strcontains(google_logging_metric.feed_notifier_user_latency[0].value_extractor, "httpRequest.latency") &&
      google_logging_metric.feed_notifier_user_latency[0].metric_descriptor[0].unit == "s" &&
      contains(google_logging_metric.feed_notifier_user_latency[0].bucket_options[0].explicit_buckets[0].bounds, 5) &&
      google_monitoring_alert_policy.feed_notifier_latency[0].conditions[0].condition_threshold[0].threshold_value == 5 &&
      !strcontains(google_monitoring_alert_policy.feed_notifier_latency[0].conditions[0].condition_threshold[0].filter, "run.googleapis.com/request_latencies")
    )
    error_message = "Public latency must include full request time and use an exact 5s bucket boundary without scheduled batch traffic."
  }
}

run "batch_budget_and_delivery_errors_stay_alerted" {
  command = plan
  assert {
    condition     = alltrue([for expected in ["/flush-pending", "httpRequest.latency>=\"90s\"", "httpRequest.status>=500"] : strcontains(google_monitoring_alert_policy.feed_notifier_flush_sla[0].conditions[0].condition_matched_log[0].filter, expected)]) && strcontains(google_monitoring_alert_policy.feed_notifier_error_logs[0].conditions[0].condition_matched_log[0].filter, "jsonPayload.level=\"ERROR\"")
    error_message = "The separate batch SLA must alert actual timeouts/5xx while retaining structured delivery error coverage."
  }
}
