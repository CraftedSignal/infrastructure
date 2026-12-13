mock_provider "github" {
  override_during = plan
}
mock_provider "cloudflare" {
  override_during = plan
}
variables {
  cloudflare_zone_id = "test-zone"
}
# These mocks check this root's Pages and reporting resources. Organization
# Actions inheritance is verified by a read-only live API check at deployment;
# this root intentionally manages no repository Actions permissions resource.
run "public_pages_inheriting_org_actions" {
  command = plan
  assert {
    condition     = github_repository.converter.visibility == "public" && github_repository_pages.converter.build_type == "workflow" && github_repository_pages.converter.cname == "convert.craftedsignal.io"
    error_message = "The converter must be a public repository with Actions-based Pages."
  }
  assert {
    condition     = length(github_actions_variable.report_endpoint) == 0 && length(github_actions_variable.bot_site_key) == 0 && !output.reporting_enabled
    error_message = "GitHub rejects empty variable values; disabled reporting must create neither variable."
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
    condition     = length(github_actions_variable.report_endpoint) == 1 && length(github_actions_variable.bot_site_key) == 1 && github_actions_variable.report_endpoint[0].value == var.report_endpoint && github_actions_variable.bot_site_key[0].value == var.bot_site_key && output.reporting_enabled
    error_message = "Only the public endpoint and score site key are passed to the Pages build."
  }
}
run "partial_reporting_configuration_stays_disabled" {
  command = plan
  variables {
    report_endpoint = "https://query-reports.craftedsignal.io/v1/reports"
  }
  assert {
    condition     = length(github_actions_variable.report_endpoint) == 0 && length(github_actions_variable.bot_site_key) == 0 && !output.reporting_enabled
    error_message = "Both public settings must be nonempty before either reporting variable is created."
  }
}
