mock_provider "google" { override_during = plan }
mock_provider "time" { override_during = plan }

variables {
  project_id                  = "craftedsignal-shared"
  org_id                      = "123456789"
  billing_account             = "ABCDEF-123456-ABCDEF"
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
}

run "billing_administrator_uses_private_input" {
  command = plan
  plan_options { target = [google_billing_account_iam_member.billing_administrator] }
  assert {
    condition     = google_billing_account_iam_member.billing_administrator.member == "user:billing-admin@reserved.example"
    error_message = "Billing administration must retain the explicitly configured private identity."
  }
}

run "reject_missing_operator" {
  command = plan
  variables { human_operator_email = "" }
  plan_options { target = [google_pubsub_subscription_iam_member.secret_rotation_operator] }
  expect_failures = [var.human_operator_email]
}

run "reject_invalid_billing_administrator" {
  command = plan
  variables { billing_administrator_email = "not-an-email" }
  plan_options { target = [google_billing_account_iam_member.billing_administrator] }
  expect_failures = [var.billing_administrator_email]
}

run "reject_invalid_billing_contact" {
  command = plan
  variables { billing_alert_email = "alerts@reserved.example\nTF_VAR_other=unexpected" }
  plan_options { target = [google_monitoring_notification_channel.billing_email] }
  expect_failures = [var.billing_alert_email]
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
