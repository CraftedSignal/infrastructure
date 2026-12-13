mock_provider "google" {}

variables {
  human_operator_email                   = "operator@reserved.example"
  billing_administrator_email            = "billing-admin@reserved.example"
  billing_alert_email                    = "billing-alerts@reserved.example"
  operator_access_cidrs                  = ["198.51.100.10/32"]
  project_id                             = "craftedsignal-shared"
  org_id                                 = "123456789"
  billing_account                        = "ABCDEF-123456-ABCDEF"
  prod_project_id                        = "craftedsignal-prod"
  enable_billing_export_view             = false
  infrastructure_rebuild_cutover_enabled = true
}

run "reject_stale_run_on_legacy_identity" {
  command = plan
  plan_options { target = [google_iam_workload_identity_pool_provider.github] }
  assert {
    condition     = lookup(google_iam_workload_identity_pool_provider.github.attribute_mapping, "attribute.run_id", "") == "'run_id' in assertion ? assertion.run_id : 'missing'"
    error_message = "The legacy provider must safely map the run ID even when a claim is missing."
  }
  assert {
    condition     = strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "(assertion.repository_id != '1477651392' || (attribute.run_id != 'missing' && attribute.run_id != '46638290725'))")
    error_message = "Deny the stale run and missing run IDs for this repository without blocking other repositories."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
