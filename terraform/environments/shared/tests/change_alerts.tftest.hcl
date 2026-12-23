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

# Removing a key from the module call would make Terraform delete a live
# policy, and a tenth key would start alerts the project never had.
run "change_alerts_are_the_nine_adopted_policies" {
  command = plan

  assert {
    condition = toset(keys(module.change_alerts.policies)) == toset([
      "audit_config_changes",
      "bucket_permission_changes",
      "compute_config_changes",
      "custom_role_changes",
      "firewall_changes",
      "project_ownership_changes",
      "sql_config_changes",
      "vpc_network_changes",
      "vpc_route_changes",
    ])
    error_message = "The shared project has exactly the nine adopted change alerts."
  }

  assert {
    condition = alltrue([
      for policy in module.change_alerts.policies :
      endswith(policy.display_name, " (shared)") &&
      policy.project == var.project_id &&
      length(policy.notification_channels) == 1 &&
      length(policy.conditions[0].condition_matched_log) == 1
    ])
    error_message = "Each change alert must be a per-change log match of this project on the established channel."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
