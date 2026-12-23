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

# A second policy next to a legacy one would notify twice, and a legacy policy
# left alone keeps hiding changes behind its open incident.
run "change_alerts_adopt_every_legacy_policy_and_add_none" {
  command = plan

  assert {
    condition     = toset(keys(module.change_alerts.policies)) == toset(keys(local.legacy_change_alert_policy_ids))
    error_message = "Each change alert of the shared project must be one adopted legacy policy."
  }

  assert {
    condition = (
      length(local.legacy_change_alert_policy_ids) == 9 &&
      length(distinct(values(local.legacy_change_alert_policy_ids))) == 9 &&
      alltrue([for id in values(local.legacy_change_alert_policy_ids) : can(regex("^[0-9]+$", id))])
    )
    error_message = "Nine distinct legacy policies exist; an identifier used twice would adopt one policy for two alerts."
  }

  assert {
    condition = alltrue([
      for policy in module.change_alerts.policies :
      endswith(policy.display_name, " (shared)") &&
      policy.project == var.project_id &&
      length(policy.notification_channels) == 1 &&
      length(policy.conditions[0].condition_matched_log) == 1
    ])
    error_message = "The adopted policies must become per-change log matches of this project on the established channel."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
