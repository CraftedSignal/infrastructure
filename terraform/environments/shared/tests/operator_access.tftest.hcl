mock_provider "google" {
  mock_resource "google_access_context_manager_access_policy" {
    defaults = { name = "123456789" }
  }
}

variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"

  project_id      = "craftedsignal-shared"
  org_id          = "123456789"
  billing_account = "ABCDEF-123456-ABCDEF"
}

run "public_source_has_no_routable_operator_default" {
  command = plan
  plan_options {
    target = [google_access_context_manager_access_level.operator]
  }
  assert {
    condition     = toset(google_access_context_manager_access_level.operator.basic[0].conditions[0].ip_subnetworks) == toset(["192.0.2.1/32"])
    error_message = "The public default must be TEST-NET; operator networks belong in private inputs."
  }
}

run "empty_conditions_cannot_allow_all_operators" {
  command = plan
  variables {
    operator_access_cidrs = []
  }
  plan_options {
    target = [google_access_context_manager_access_level.operator]
  }
  expect_failures = [var.operator_access_cidrs]
}

run "worldwide_operator_access_is_rejected" {
  command = plan
  variables {
    operator_access_cidrs = ["0.0.0.0/0"]
  }
  plan_options {
    target = [google_access_context_manager_access_level.operator]
  }
  expect_failures = [var.operator_access_cidrs]
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
