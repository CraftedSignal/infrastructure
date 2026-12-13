mock_provider "google" {
  override_during = plan
}

variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
  project_id                  = "craftedsignal-shared-test"
  org_id                      = "123456789012"
  billing_account             = "000000-000000-000000"
}

run "shared_denials_alert" {
  command = plan

  plan_options {
    target = [google_monitoring_alert_policy.audit_access_denied]
  }

  assert {
    condition = alltrue([
      strcontains(google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter, "protoPayload.status.code=7"),
      strcontains(google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter, "GKE Warden constraints violations"),
      google_monitoring_alert_policy.audit_access_denied.enabled,
    ])
    error_message = "The shared project must alert on audited access denials."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
