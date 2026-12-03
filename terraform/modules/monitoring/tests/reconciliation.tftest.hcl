mock_provider "google" { override_during = plan }

variables {
  project_id           = "craftedsignal-prod-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-prod-test/locations/europe-west1/keyRings/test/cryptoKeys/storage"
  environment          = "prod"
  app_domain           = "app.example.test"
  feed_notifier_domain = "feed.example.test"
  slack_channel        = "#alerts-test"
  slack_token          = "test-only-not-a-token"
  slack_token_revision = "1"
}

run "monitor_real_app_load_balancer_and_keep_vpc_compatible_checks" {
  command = plan

  plan_options {
    target = [
      google_monitoring_slo.app_availability,
      google_monitoring_slo.app_latency,
      google_monitoring_uptime_check_config.feed_notifier,
      google_monitoring_alert_policy.vertex_ai_request_errors,
      google_monitoring_alert_policy.vertex_ai_throttling,
    ]
  }

  assert {
    condition = alltrue([
      strcontains(google_monitoring_slo.app_availability.request_based_sli[0].good_total_ratio[0].total_service_filter, "loadbalancing.googleapis.com/https/request_count"),
      strcontains(google_monitoring_slo.app_availability.request_based_sli[0].good_total_ratio[0].good_service_filter, "response_code_class"),
      strcontains(google_monitoring_slo.app_latency.request_based_sli[0].distribution_cut[0].distribution_filter, "loadbalancing.googleapis.com/https/total_latencies"),
      strcontains(google_monitoring_slo.app_latency.request_based_sli[0].distribution_cut[0].distribution_filter, "craftedsignal-craftedsignal"),
      length(google_monitoring_uptime_check_config.feed_notifier) == 0,
      length(google_monitoring_alert_policy.vertex_ai_request_errors.alert_strategy[0].notification_rate_limit) == 0,
      length(google_monitoring_alert_policy.vertex_ai_throttling.alert_strategy[0].notification_rate_limit) == 0,
    ])
    error_message = "SLOs must use the app load balancer; VPC-incompatible checks and log-only rate limits must stay disabled."
  }
}
