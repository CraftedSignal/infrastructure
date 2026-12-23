mock_provider "google" {
  override_during = plan
  mock_resource "google_monitoring_notification_channel" {
    defaults = { enabled = true }
  }
  mock_data "google_monitoring_notification_channel" {
    defaults = { name = "projects/craftedsignal-shared/notificationChannels/slack-shared" }
  }
}

variables {
  operator_access_cidrs       = ["198.51.100.10/32"]
  project_id                  = "craftedsignal-shared"
  org_id                      = "123456789012"
  billing_account             = "ABCDEF-123456-ABCDEF"
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
  breakglass_user_emails      = ["breakglass-one@craftedsignal.io"]
  breakglass_alert_email      = "security-alerts@example.net"
}

run "security_and_state_alerts_use_shared_slack" {
  command = plan
  plan_options {
    target = [
      data.google_monitoring_notification_channel.shared_alerts,
      google_monitoring_notification_channel.breakglass,
      google_monitoring_alert_policy.breakglass,
      google_monitoring_alert_policy.runtime_security_failure,
      google_monitoring_alert_policy.runtime_security_failure_reason,
      google_monitoring_alert_policy.runtime_security_absent,
      google_monitoring_alert_policy.state_bucket_non_terraform_access,
      google_monitoring_alert_policy.state_bucket_security_changes,
    ]
  }

  assert {
    condition = alltrue([
      for channels in [
        google_monitoring_alert_policy.breakglass[0].notification_channels,
        google_monitoring_alert_policy.runtime_security_failure[0].notification_channels,
        google_monitoring_alert_policy.runtime_security_failure_reason[0].notification_channels,
        google_monitoring_alert_policy.runtime_security_absent[0].notification_channels,
        google_monitoring_alert_policy.state_bucket_non_terraform_access.notification_channels,
        google_monitoring_alert_policy.state_bucket_security_changes.notification_channels,
      ] : toset(channels) == toset([data.google_monitoring_notification_channel.shared_alerts.name])
    ])
    error_message = "Every shared security and state alert must retain delivery through shared Slack."
  }

  assert {
    condition     = google_monitoring_notification_channel.breakglass[0].enabled == false
    error_message = "The retained emergency email channel must not deliver alert emails."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}

run "disabled_shared_native_slack_is_rejected" {
  command = plan
  plan_options { target = [data.google_monitoring_notification_channel.shared_alerts] }
  override_data {
    target = data.google_monitoring_notification_channel.shared_alerts
    values = { enabled = false }
  }
  expect_failures = [data.google_monitoring_notification_channel.shared_alerts]
}

run "budget_preserves_native_rules_until_route_cutover" {
  command = plan
  variables { monthly_budget_eur = "200" }
  plan_options {
    target = [google_billing_budget.monthly, google_monitoring_notification_channel.billing_email]
  }
  assert {
    condition = alltrue([
      google_billing_budget.monthly.amount[0].specified_amount[0].currency_code == "EUR",
      google_billing_budget.monthly.amount[0].specified_amount[0].units == "200",
      toset([for rule in google_billing_budget.monthly.threshold_rules : "${rule.spend_basis}:${rule.threshold_percent}"]) == toset(["CURRENT_SPEND:0.5", "CURRENT_SPEND:0.8", "CURRENT_SPEND:1", "FORECASTED_SPEND:1"]),
      !google_billing_budget.monthly.all_updates_rule[0].disable_default_iam_recipients,
      google_billing_budget.monthly.all_updates_rule[0].enable_project_level_recipients == null,
      google_billing_budget.monthly.all_updates_rule[0].pubsub_topic == null || google_billing_budget.monthly.all_updates_rule[0].pubsub_topic == "",
      toset(google_billing_budget.monthly.all_updates_rule[0].monitoring_notification_channels) == toset([google_monitoring_notification_channel.billing_email.name]),
      google_monitoring_notification_channel.billing_email.enabled == false,
    ])
    error_message = "Before the verified route cutover, preserve the existing budget, native actual/forecast thresholds and default IAM notification rule; keep the real custom email channel disabled."
  }
}
