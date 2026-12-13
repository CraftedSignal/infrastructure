mock_provider "github" {
  override_during = plan
}
run "public_pages_without_cloud_identity" {
  command = plan
  assert {
    condition     = github_repository.converter.visibility == "public" && github_repository_pages.converter.build_type == "workflow"
    error_message = "The converter must be a public repository with Actions-based Pages."
  }
  assert {
    condition     = github_actions_variable.report_endpoint.value == "" && github_actions_variable.bot_site_key.value == ""
    error_message = "Reporting remains disabled until its edge is explicitly enabled."
  }
  assert {
    condition     = github_repository_environment_deployment_policy.pages_main.branch_pattern == "main"
    error_message = "Pages deployments must be restricted to main."
  }
}
run "public_reporting_configuration" {
  command = plan
  variables {
    report_endpoint = "https://query-reports.craftedsignal.io/v1/reports"
    bot_site_key    = "public-score-key"
  }
  assert {
    condition     = github_actions_variable.report_endpoint.value == var.report_endpoint && github_actions_variable.bot_site_key.value == var.bot_site_key && output.reporting_enabled
    error_message = "Only the public endpoint and score site key are passed to the Pages build."
  }
}
