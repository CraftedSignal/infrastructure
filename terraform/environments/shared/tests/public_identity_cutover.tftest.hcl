mock_provider "google" {
  override_during = plan
  override_resource {
    target = google_iam_workload_identity_pool.github
    values = { name = "projects/671785339580/locations/global/workloadIdentityPools/github-actions" }
  }
  override_resource {
    target = google_iam_workload_identity_pool.github_public[0]
    values = { name = "projects/671785339580/locations/global/workloadIdentityPools/github-public-actions" }
  }
}
variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
  operator_access_cidrs       = ["198.51.100.10/32"]
  project_id                  = "craftedsignal-shared"
  org_id                      = "123456789"
  billing_account             = "ABCDEF-123456-ABCDEF"
  prod_project_id             = "craftedsignal-prod"
  enable_billing_export_view  = false
}
run "default_has_no_public_identity_or_binding" {
  command = plan
  plan_options { target = [google_iam_workload_identity_pool.github_public, google_iam_workload_identity_pool_provider.github_public, google_service_account_iam_member.public_workflow, google_access_context_manager_service_perimeter.craftedsignal] }
  assert {
    condition     = length(google_iam_workload_identity_pool.github_public) == 0 && length(google_iam_workload_identity_pool_provider.github_public) == 0 && length(google_service_account_iam_member.public_workflow) == 0
    error_message = "The default private configuration must add no public identity or impersonation bindings."
  }
  assert {
    condition     = alltrue([for k in ["github-wif-infrastructure", "github-wif-runtime-security", "github-wif-cloudsql-backup-check"] : alltrue([for identity in local.vpcsc_ingress_rules_base[k].identities : !strcontains(identity, "-public/") && !strcontains(identity, "github-public-actions")])])
    error_message = "Default perimeter rules must not admit public pools."
  }
}
run "prepared_provider_is_disabled_and_workflow_scoped" {
  command = plan
  variables { public_identity_prepared = true }
  plan_options { target = [google_iam_workload_identity_pool.github_public, google_iam_workload_identity_pool_provider.github_public, google_service_account_iam_member.public_workflow, google_access_context_manager_service_perimeter.craftedsignal] }
  assert {
    condition     = length(google_iam_workload_identity_pool_provider.github_public[0].display_name) > 0 && length(google_iam_workload_identity_pool_provider.github_public[0].display_name) <= 32
    error_message = "The public provider display name must fit Google's 32-character limit."
  }
  assert {
    condition     = google_iam_workload_identity_pool.github_public[0].disabled && google_iam_workload_identity_pool_provider.github_public[0].disabled && length(google_service_account_iam_member.public_workflow) == 4
    error_message = "Preparation must create a disabled public pool and its four isolated shared grants."
  }
  assert {
    condition     = alltrue([for k, v in local.public_workflow_bindings : google_service_account_iam_member.public_workflow[k].member == "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/${v.workflow}@refs/heads/main"])
    error_message = "Every impersonation grant must be scoped to its exact public workflow."
  }
  assert {
    condition     = alltrue([for value in ["assertion.repository_visibility == 'public'", "assertion.repository_id == '1477651392'", "assertion.repository_owner_id == '217312886'", "assertion.ref == 'refs/heads/main'", "assertion.event_name != 'pull_request'", "assertion.event_name != 'pull_request_target'"] : strcontains(google_iam_workload_identity_pool_provider.github_public[0].attribute_condition, value)])
    error_message = "The public provider must retain repository, ref, visibility and PR restrictions."
  }
  assert {
    condition     = alltrue([for workflow in keys(local.public_workflows) : contains(local.vpcsc_ingress_rules_base["github-wif-infrastructure"].identities, "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/${workflow}@refs/heads/main") if workflow != "cloudsql-backup-check.yml"]) && contains(local.vpcsc_ingress_rules_base["github-wif-runtime-security"].identities, "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security-public/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main")
    error_message = "Prepared perimeter entries must bind exact workflow attributes in the separate public pools."
  }
  assert {
    condition     = contains(local.vpcsc_ingress_rules_base["github-wif-cloudsql-backup-check"].identities, "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/cloudsql-backup-check.yml@refs/heads/main") && !contains(local.vpcsc_ingress_rules_base["github-wif-infrastructure"].identities, "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/cloudsql-backup-check.yml@refs/heads/main")
    error_message = "The public backup identity is limited to the dedicated production ingress rule."
  }
}
run "cannot_enable_without_preparing" {
  command = plan
  variables { public_identity_enabled = true }
  plan_options { target = [google_iam_workload_identity_pool.github_public] }
  expect_failures = [var.public_identity_enabled]
}

run "explicit_enable_keeps_exact_public_trust" {
  command = plan
  variables {
    public_identity_prepared = true
    public_identity_enabled  = true
  }
  plan_options { target = [google_iam_workload_identity_pool.github_public, google_iam_workload_identity_pool_provider.github_public] }
  assert {
    condition     = !google_iam_workload_identity_pool.github_public[0].disabled && !google_iam_workload_identity_pool_provider.github_public[0].disabled && strcontains(google_iam_workload_identity_pool_provider.github_public[0].attribute_condition, "assertion.repository_visibility == 'public'") && strcontains(google_iam_workload_identity_pool_provider.github_public[0].attribute_condition, "assertion.event_name != 'pull_request'")
    error_message = "Enabling the separate provider must retain public-only and PR-deny trust."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
