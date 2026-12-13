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
      google_monitoring_alert_policy.runtime_security_failure[0].enabled &&
      !google_monitoring_alert_policy.runtime_security_absent[0].enabled &&
      google_monitoring_alert_policy.runtime_security_failure[0].severity == "ERROR" &&
      google_monitoring_alert_policy.runtime_security_absent[0].severity == "WARNING" &&
      google_monitoring_alert_policy.runtime_security_absent[0].conditions[0].condition_absent[0].duration == "82800s" &&
      length(google_monitoring_alert_policy.runtime_security_failure[0].notification_channels) == 1 &&
      length(google_monitoring_alert_policy.runtime_security_absent[0].notification_channels) == 1
    )
    error_message = "The scanner must publish status only, with failure and gated missing-run alerts to the established channel."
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
