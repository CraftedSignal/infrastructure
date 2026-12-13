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
    condition     = length(github_actions_variable.report_endpoint) == 0 && length(github_actions_variable.bot_site_key) == 0 && !output.reporting_enabled
    error_message = "GitHub rejects empty variable values; disabled reporting must create neither variable."
  }
  assert {
    condition = (
      github_actions_repository_permissions.converter.allowed_actions == "selected" &&
      !github_actions_repository_permissions.converter.allowed_actions_config[0].github_owned_allowed &&
      !github_actions_repository_permissions.converter.allowed_actions_config[0].verified_allowed &&
      github_actions_repository_permissions.converter.sha_pinning_required &&
      toset(github_actions_repository_permissions.converter.allowed_actions_config[0].patterns_allowed) == toset([
        "actions/checkout@*", "actions/setup-node@*", "actions/setup-go@*",
        "actions/upload-pages-artifact@*", "actions/deploy-pages@*",
      ])
    )
    error_message = "Repository Actions must use the exact narrow approved list with SHA pinning and no blanket GitHub-owned admission."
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
