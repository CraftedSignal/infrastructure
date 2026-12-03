variable "public_identity_prepared" {
  type    = bool
  default = false
}

variable "public_identity_enabled" {
  type    = bool
  default = false
  validation {
    condition     = !var.public_identity_enabled || var.public_identity_prepared
    error_message = "Public scanner identity cannot be enabled before preparation."
  }
}

resource "google_iam_workload_identity_pool" "scanner_public" {
  count                     = var.public_identity_prepared ? 1 : 0
  project                   = var.shared_project_id
  workload_identity_pool_id = "runtime-security-public"
  display_name              = "Public runtime security workflow"
  disabled                  = !var.public_identity_enabled
}

resource "google_iam_workload_identity_pool_provider" "scanner_public" {
  count                              = var.public_identity_prepared ? 1 : 0
  project                            = var.shared_project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.scanner_public[0].workload_identity_pool_id
  workload_identity_pool_provider_id = "github-main"
  display_name                       = "Public runtime security main"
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
    "assertion.workflow_ref == 'CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main'",
    "assertion.event_name != 'pull_request' && assertion.event_name != 'pull_request_target'",
    "assertion.event_name in ['schedule', 'workflow_dispatch']",
  ])
  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["${google_iam_workload_identity_pool.scanner_public[0].name}/providers/github-main"]
  }
}

resource "google_service_account_iam_member" "scanner_public" {
  count              = var.public_identity_prepared ? 1 : 0
  service_account_id = google_service_account.scanner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.scanner_public[0].name}/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main"
}
