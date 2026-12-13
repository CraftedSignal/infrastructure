mock_provider "google" {
  override_during = plan
}
mock_provider "cloudflare" {
  override_during = plan
}
override_resource {
  target          = google_recaptcha_enterprise_key.reporting
  override_during = plan
  values = {
    name = "score-only-site-key"
  }
}
variables {
  project_id         = "craftedsignal-converter-test"
  org_id             = "123456789012"
  billing_account    = "ABCDEF-123456-ABCDEF"
  cloudflare_zone_id = "test-zone"
  report_readers     = ["group:query-reports@example.com"]
}

run "bootstrap_keeps_reporting_disabled" {
  command = plan
  assert {
    condition     = length(google_cloud_run_v2_service.collector) == 0 && length(google_compute_global_forwarding_rule.collector) == 0 && length(google_compute_security_policy.reporting) == 0
    error_message = "No image pin means no running endpoint or paid edge."
  }
  assert {
    condition     = output.frontend.REPORT_ENDPOINT == "" && output.frontend.BOT_SITE_KEY == ""
    error_message = "Unready reporting must stay disabled in the static build."
  }
}

run "enabled_endpoint_is_private_behind_blocking_edge" {
  command = plan
  variables {
    container_image = "europe-west1-docker.pkg.dev/craftedsignal-converter-test/query-converter-reports/collector@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }
  assert {
    condition     = google_cloud_run_v2_service.collector[0].ingress == "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" && google_cloud_run_v2_service.collector[0].default_uri_disabled
    error_message = "Direct run.app ingress must not bypass the WAF."
  }
  assert {
    condition     = alltrue([for rule in google_compute_security_policy.reporting[0].rule : !rule.preview && rule.action != "redirect"])
    error_message = "All WAF rules must be enforced; no challenge/redirect is allowed."
  }
  assert {
    condition     = length(google_compute_security_policy.reporting[0].recaptcha_options_config) == 0 && google_recaptcha_enterprise_key.reporting.web_settings[0].integration_type == "SCORE" && length(google_recaptcha_enterprise_key.reporting.waf_settings) == 0
    error_message = "Use regular score-only server assessments, never challenge or WAF session keys."
  }
  assert {
    condition     = google_compute_security_policy.reporting[0].advanced_options_config[0].log_level == "NORMAL" && !google_compute_backend_service.collector[0].log_config[0].enable
    error_message = "Access URLs and verbose body-match snippets must not be logged."
  }
  assert {
    condition     = alltrue([for rule in google_compute_security_policy.reporting[0].rule : rule.rate_limit_options[0].enforce_on_key == "IP" && rule.rate_limit_options[0].exceed_action == "deny(429)" if rule.action == "throttle"])
    error_message = "The edge rate limiter must use peer IP and deny excess traffic."
  }
  assert {
    condition     = google_logging_project_bucket_config.reports.retention_days == 30 && google_logging_project_exclusion.reports_default.filter == google_logging_project_sink.reports.filter
    error_message = "Store raw reports for 30 days in a single private destination."
  }
  assert {
    condition     = google_cloud_run_v2_service.collector[0].template[0].scaling[0].max_instance_count == 1 && google_cloud_run_v2_service.collector[0].template[0].containers[0].image == var.container_image
    error_message = "Terraform owns the immutable image pin and bounded instance count."
  }
  assert {
    condition     = output.frontend.REPORT_ENDPOINT == "https://query-reports.craftedsignal.io/v1/reports" && output.frontend.BOT_SITE_KEY == "score-only-site-key"
    error_message = "Only public reporting configuration is provided to the frontend."
  }
}

run "reject_mutable_image" {
  command = plan
  variables {
    container_image = "europe-west1-docker.pkg.dev/craftedsignal-converter-test/query-converter-reports/collector:latest"
  }
  expect_failures = [var.container_image]
}
