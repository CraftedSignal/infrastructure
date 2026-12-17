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

  assert {
    condition = strcontains(
      google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter,
      "AND NOT (\n  LOG_ID(\"cloudaudit.googleapis.com/policy\")\n  AND protoPayload.serviceName=\"artifactregistry.googleapis.com\"\n  AND protoPayload.methodName=\"artifactregistry.googleapis.com/DockerRead\"\n  AND NOT protoPayload.authenticationInfo.principalEmail:*\n  AND NOT protoPayload.authenticationInfo.principalSubject:*\n)"
    )
    error_message = "The shared alert must exclude only perimeter-denied registry reads that carry neither a principal email nor a principal subject."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
