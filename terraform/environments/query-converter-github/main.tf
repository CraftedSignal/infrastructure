# Public frontend Actions receives only GitHub's short-lived Pages deployment
# token. No GCP identity, secret or workload-identity trust is provisioned here.
locals {
  reporting_enabled = var.report_endpoint != "" && var.bot_site_key != ""
}

resource "github_repository" "converter" {
  name                   = "query-converter"
  description            = "Local browser conversion of a bounded subset of six SIEM query languages."
  visibility             = "public"
  auto_init              = true
  has_issues             = true
  has_projects           = false
  has_wiki               = false
  delete_branch_on_merge = true
  allow_squash_merge     = true
  allow_merge_commit     = false
  allow_rebase_merge     = false
  archive_on_destroy     = true
  security_and_analysis {
    secret_scanning {
      status = "enabled"
    }
    secret_scanning_push_protection {
      status = "enabled"
    }
  }
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [pages, vulnerability_alerts]
  }
}

resource "github_repository_pages" "converter" {
  repository = github_repository.converter.name
  build_type = "workflow"
  depends_on = [github_branch_default.main]
}
resource "github_repository_vulnerability_alerts" "converter" {
  repository = github_repository.converter.name
  enabled    = true
}

resource "github_branch_default" "main" {
  repository = github_repository.converter.name
  branch     = "main"
}

resource "github_actions_repository_permissions" "converter" {
  repository           = github_repository.converter.name
  enabled              = true
  allowed_actions      = "selected"
  sha_pinning_required = true
  allowed_actions_config {
    github_owned_allowed = false
    verified_allowed     = false
    patterns_allowed = [
      "actions/checkout@*", "actions/setup-node@*", "actions/setup-go@*",
      "actions/upload-pages-artifact@*", "actions/deploy-pages@*",
    ]
  }
}

resource "github_repository_environment" "pages" {
  repository  = github_repository.converter.name
  environment = "github-pages"
  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}
resource "github_repository_environment_deployment_policy" "pages_main" {
  repository     = github_repository.converter.name
  environment    = github_repository_environment.pages.environment
  branch_pattern = "main"
}

resource "github_actions_variable" "report_endpoint" {
  count         = local.reporting_enabled ? 1 : 0
  repository    = github_repository.converter.name
  variable_name = "REPORT_ENDPOINT"
  value         = var.report_endpoint
}
resource "github_actions_variable" "bot_site_key" {
  count         = local.reporting_enabled ? 1 : 0
  repository    = github_repository.converter.name
  variable_name = "BOT_SITE_KEY"
  value         = var.bot_site_key
}
