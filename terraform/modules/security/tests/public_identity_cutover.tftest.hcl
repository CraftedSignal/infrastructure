mock_provider "google" { override_during = plan }
variables {
  project_id                    = "craftedsignal-test"
  project_number                = "123456789012"
  region                        = "europe-west1"
  environment                   = "prod"
  workload_identity_pool_name   = "projects/123456789012/locations/global/workloadIdentityPools/github-actions"
  allowed_policy_member_domains = ["C0123456789"]
}
run "public_grants_absent_by_default" {
  command = plan
  plan_options { target = [google_service_account_iam_member.app_deploy_public_workload_identity, google_service_account_iam_member.terraform_public_workload_identity, google_service_account_iam_member.threat_bot_deploy_public_workload_identity] }
  assert {
    condition     = length(google_service_account_iam_member.app_deploy_public_workload_identity) == 0 && length(google_service_account_iam_member.terraform_public_workload_identity) == 0 && length(google_service_account_iam_member.threat_bot_deploy_public_workload_identity) == 0
    error_message = "Default prod identity has no public grants."
  }
}
run "public_grants_are_distinct_and_exactly_workflow_scoped" {
  command = plan
  variables { public_identity_prepared = true }
  plan_options { target = [google_service_account_iam_member.app_deploy_public_workload_identity, google_service_account_iam_member.terraform_public_workload_identity, google_service_account_iam_member.threat_bot_deploy_public_workload_identity] }
  assert {
    condition = alltrue([
      for binding in [
        { grant = google_service_account_iam_member.app_deploy_public_workload_identity[0], workflow = "deploy-app.yml" },
        { grant = google_service_account_iam_member.terraform_public_workload_identity[0], workflow = "deploy-infra.yml" },
        { grant = google_service_account_iam_member.threat_bot_deploy_public_workload_identity[0], workflow = "deploy-threat-bot.yml" },
      ] : binding.grant.role == "roles/iam.workloadIdentityUser" && binding.grant.member == "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/${binding.workflow}@refs/heads/main"
    ])
    error_message = "Each prod grant must be limited to its exact public workflow."
  }
}
