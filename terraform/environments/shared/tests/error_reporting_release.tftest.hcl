mock_provider "google" { override_during = plan }

variables {
  project_id                  = "craftedsignal-shared"
  org_id                      = "123456789"
  billing_account             = "ABCDEF-123456-ABCDEF"
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
}

# The companion CEL test evaluates these rendered provider conditions against
# independent claim fixtures. Neither run reads production state or calls GCP.
run "default_release_trust" {
  command = plan
  plan_options { target = [google_iam_workload_identity_pool_provider.github] }
}

run "cutover_release_trust" {
  command = plan
  variables { infrastructure_rebuild_cutover_enabled = true }
  plan_options { target = [google_iam_workload_identity_pool_provider.github] }
}
