# This opt-in prepares public identities without changing the existing private
# providers. The pool/provider remain disabled until a separate activation.
variable "public_identity_prepared" {
  type    = bool
  default = false
}

variable "public_identity_enabled" {
  type    = bool
  default = false
  validation {
    condition     = !var.public_identity_enabled || var.public_identity_prepared
    error_message = "Public identity cannot be enabled before preparation."
  }
}

locals {
  public_workflows = {
    "deploy-app.yml"                 = ["push", "workflow_dispatch"]
    "deploy-infra.yml"               = ["schedule", "workflow_dispatch"]
    "deploy-threat-bot.yml"          = ["workflow_dispatch"]
    "deploy-kms-version-cleanup.yml" = ["workflow_dispatch"]
    "cloudsql-backup-check.yml"      = ["schedule", "workflow_dispatch"]
  }
  public_workflow_bindings = {
    app_image   = { service_account = google_service_account.app_image_deploy.name, workflow = "deploy-app.yml" }
    terraform   = { service_account = google_service_account.terraform.name, workflow = "deploy-infra.yml" }
    ti_publish  = { service_account = google_service_account.ti_bot_publish.name, workflow = "deploy-threat-bot.yml" }
    kms_publish = { service_account = google_service_account.kms_publish.name, workflow = "deploy-kms-version-cleanup.yml" }
  }
}

resource "google_iam_workload_identity_pool" "github_public" {
  count                     = var.public_identity_prepared ? 1 : 0
  project                   = var.project_id
  workload_identity_pool_id = "github-public-actions"
  display_name              = "Public infrastructure workflows"
  disabled                  = !var.public_identity_enabled
}

resource "google_iam_workload_identity_pool_provider" "github_public" {
  count                              = var.public_identity_prepared ? 1 : 0
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_public[0].workload_identity_pool_id
  workload_identity_pool_provider_id = "github-main"
  display_name                       = "Public infrastructure main"
  disabled                           = !var.public_identity_enabled
  attribute_mapping = {
    "google.subject"                = "assertion.sub"
    "attribute.repository_id"       = "assertion.repository_id"
    "attribute.repository_owner_id" = "assertion.repository_owner_id"
    "attribute.ref"                 = "assertion.ref"
    "attribute.workflow_ref"        = "assertion.workflow_ref"
    "attribute.event_name"          = "assertion.event_name"
  }
  attribute_condition = join(" && ", [
    "assertion.repository == 'CraftedSignal/infrastructure'",
    "assertion.repository_id == '1477651392'",
    "assertion.repository_owner_id == '217312886'",
    "assertion.repository_visibility == 'public'",
    "assertion.ref == 'refs/heads/main'",
    "assertion.event_name != 'pull_request' && assertion.event_name != 'pull_request_target'",
    "(${join(" || ", [for workflow, events in local.public_workflows : "(assertion.workflow_ref == 'CraftedSignal/infrastructure/.github/workflows/${workflow}@refs/heads/main' && assertion.event_name in [${join(", ", [for event in events : "'${event}'"])}])"])})",
  ])
  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["${google_iam_workload_identity_pool.github_public[0].name}/providers/github-main"]
  }
}

resource "google_service_account_iam_member" "public_workflow" {
  for_each           = var.public_identity_prepared ? local.public_workflow_bindings : {}
  service_account_id = each.value.service_account
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_public[0].name}/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/${each.value.workflow}@refs/heads/main"
}
