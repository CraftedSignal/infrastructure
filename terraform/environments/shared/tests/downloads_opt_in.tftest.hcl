mock_provider "google" { override_during = plan }
mock_provider "time" { override_during = plan }

variables {
  project_id                  = "craftedsignal-shared"
  prod_project_id             = "craftedsignal-prod"
  org_id                      = "123456789012"
  billing_account             = "ABCDEF-123456-ABCDEF"
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing@reserved.example"
  billing_alert_email         = "billing@reserved.example"
  operator_access_cidrs       = ["198.51.100.10/32"]
}

run "enabling_requires_an_immutable_repository_id" {
  command = plan
  variables { enable_downloads = true }
  plan_options { target = [google_iam_workload_identity_pool_provider.github] }
  expect_failures = [var.downloads_github_repository_id]
}

run "disabled_by_default_keeps_existing_trust_and_resources" {
  command = plan
  plan_options {
    target = [
      google_iam_workload_identity_pool_provider.github,
      google_artifact_registry_repository.downloads,
      google_service_account.downloads_release,
      google_artifact_registry_repository_iam_member.readers,
      google_access_context_manager_service_perimeter.craftedsignal,
    ]
  }
  assert {
    condition = (
      !var.enable_downloads &&
      length(google_artifact_registry_repository.downloads) == 0 &&
      length(google_service_account.downloads_release) == 0 &&
      !contains(keys(local.artifact_registry_reader_bindings), "prod-terraform-downloads") &&
      !contains(keys(local.vpcsc_ingress_rules), "github-wif-downloads") &&
      !contains(keys(local.vpcsc_ingress_rules), "downloads-release") &&
      !strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "CraftedSignal/downloads")
    )
    error_message = "Disabled downloads must not create resources or widen trusted identities, readers or perimeter ingress."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
