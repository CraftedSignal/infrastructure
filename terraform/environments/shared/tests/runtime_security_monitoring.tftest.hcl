mock_provider "google" {}
mock_provider "time" {}

variables {
  operator_access_cidrs       = ["198.51.100.10/32"]
  project_id                  = "craftedsignal-shared"
  org_id                      = "123456789012"
  billing_account             = "ABCDEF-123456-ABCDEF"
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing@reserved.example"
  billing_alert_email         = "billing@reserved.example"
  breakglass_user_emails      = ["breakglass-one@craftedsignal.io"]
  breakglass_alert_email      = "security-alerts@example.net"
}

run "runtime_security_monitoring_uses_scoped_telemetry_and_delivery" {
  command = plan
  assert {
    condition = (
      toset(google_project_iam_custom_role.runtime_security_status_writer.permissions) == toset(["logging.logEntries.create"]) &&
      google_project_iam_member.runtime_security_status_writer.member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com" &&
      local.vpcsc_ingress_rules["runtime-security-status"].operations["logging.googleapis.com"] == ["LoggingServiceV2.WriteLogEntries"] &&
      google_monitoring_alert_policy.runtime_security_failure_reason[0].enabled &&
      !google_monitoring_alert_policy.runtime_security_absent[0].enabled &&
      google_monitoring_alert_policy.runtime_security_failure_reason[0].severity == "ERROR" &&
      google_monitoring_alert_policy.runtime_security_absent[0].severity == "WARNING" &&
      google_monitoring_alert_policy.runtime_security_absent[0].conditions[0].condition_absent[0].duration == "82800s" &&
      length(google_monitoring_alert_policy.runtime_security_failure_reason[0].notification_channels) == 1 &&
      length(google_monitoring_alert_policy.runtime_security_absent[0].notification_channels) == 1
    )
    error_message = "The scanner must publish fixed status telemetry, with failure and gated missing-run alerts to the established channel."
  }
}

run "failure_alert_names_the_reason_and_the_run" {
  command = plan
  assert {
    condition = (
      google_monitoring_alert_policy.runtime_security_failure_reason[0].conditions[0].condition_matched_log[0].filter == google_logging_metric.runtime_security_failure.filter &&
      google_monitoring_alert_policy.runtime_security_failure_reason[0].conditions[0].condition_matched_log[0].label_extractors == tomap({
        reason      = "EXTRACT(jsonPayload.reason)"
        run_id      = "EXTRACT(jsonPayload.run_id)"
        run_attempt = "EXTRACT(jsonPayload.run_attempt)"
      }) &&
      length(google_monitoring_alert_policy.runtime_security_failure_reason[0].conditions) == 1 &&
      google_monitoring_alert_policy.runtime_security_failure_reason[0].alert_strategy[0].notification_rate_limit[0].period == "300s"
    )
    error_message = "Every failed scanner run must raise one alert that carries its reason codes and run identity."
  }
  assert {
    condition = alltrue([
      for reference in ["$${log.extracted_label.reason}", "/actions/runs/$${log.extracted_label.run_id}", "runs/$${log.extracted_label.run_id}-$${log.extracted_label.run_attempt}.json.gz"] :
      strcontains(google_monitoring_alert_policy.runtime_security_failure_reason[0].documentation[0].content, reference)
    ])
    error_message = "The notification must show the reason, the Actions run and the private report object."
  }
}

run "superseded_threshold_alert_stays_but_never_notifies" {
  command = plan
  assert {
    condition = (
      !google_monitoring_alert_policy.runtime_security_failure[0].enabled &&
      google_monitoring_alert_policy.runtime_security_failure[0].display_name != google_monitoring_alert_policy.runtime_security_failure_reason[0].display_name
    )
    error_message = "One failed run must raise one notification: the reasonless policy stays disabled next to its replacement."
  }
}

run "missing_run_alert_requires_explicit_activation" {
  command = plan
  variables { runtime_security_monitoring_active = true }
  assert {
    condition     = google_monitoring_alert_policy.runtime_security_absent[0].enabled
    error_message = "Enable the missing-run alert after the first verified status sample."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
