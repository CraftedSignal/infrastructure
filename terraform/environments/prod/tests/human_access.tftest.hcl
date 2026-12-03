mock_provider "google" {
  override_during = plan
  mock_data "google_project" {
    defaults = { org_id = "123456789012", number = "987654321098" }
  }
}
mock_provider "random" {}
mock_provider "kubernetes" {}
mock_provider "kubernetes" { alias = "runtime_security" }
mock_provider "helm" {}
mock_provider "helm" { alias = "application" }
mock_provider "cloudflare" {}
mock_provider "time" {}

override_module {
  target = module.security
  outputs = {
    terraform_service_account_email = "sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"
  }
}

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "unused-test-token"
}

run "no_standing_owner_in_final_configuration" {
  command = plan
  variables { human_owner_migration_adopt = false }
  plan_options {
    target = [google_project_iam_member.human_owner_migration, google_privileged_access_manager_entitlement.human_emergency, google_project_iam_member.human_read]
  }
  assert {
    condition     = length(google_project_iam_member.human_owner_migration) == 0
    error_message = "The canonical production configuration must not retain human Owner."
  }
  assert {
    condition = alltrue([for entitlement in google_privileged_access_manager_entitlement.human_emergency :
      entitlement.max_request_duration == "3600s" &&
      toset(entitlement.eligible_users[0].principals) == toset(["user:operator@reserved.example"]) &&
      length(entitlement.requester_justification_config[0].unstructured) == 1 &&
      length(entitlement.requester_justification_config[0].not_mandatory) == 0 &&
      length(entitlement.approval_workflow) == 0 &&
      entitlement.privileged_access[0].gcp_iam_access[0].resource == "//cloudresourcemanager.googleapis.com/projects/craftedsignal-prod"
    ])
    error_message = "Emergency access must require justification, expire within one hour, and target only the production operator/project."
  }
  assert {
    condition = toset(keys(google_privileged_access_manager_entitlement.human_emergency)) == toset([
      "iam-recovery", "gke", "cloudsql", "network", "runtime", "secrets", "kms"
      ]) && alltrue([for entitlement in google_privileged_access_manager_entitlement.human_emergency : alltrue([
        for binding in entitlement.privileged_access[0].gcp_iam_access[0].role_bindings :
        !contains(["roles/owner", "roles/editor", "roles/viewer", "roles/admin"], binding.role) && !endswith(binding.role, ".serviceAgent")
    ])])
    error_message = "Emergency duties must be separate and cannot use basic or service-agent roles."
  }
  assert {
    condition = alltrue([for duty, roles in {
      iam-recovery = ["roles/resourcemanager.projectIamAdmin", "roles/privilegedaccessmanager.admin"]
      gke          = ["roles/container.admin"]
      cloudsql     = ["roles/cloudsql.admin"]
      network      = ["roles/compute.networkAdmin", "roles/compute.securityAdmin"]
      runtime      = ["roles/run.admin", "roles/iam.serviceAccountUser"]
      secrets      = ["roles/secretmanager.admin"]
      kms          = ["roles/cloudkms.admin"]
      } : toset([
        for binding in google_privileged_access_manager_entitlement.human_emergency[duty].privileged_access[0].gcp_iam_access[0].role_bindings : binding.role
    ]) == toset(roles)])
    error_message = "Each duty must activate exactly its reviewed service-specific emergency roles."
  }
  assert {
    condition = toset([for grant in google_project_iam_member.human_read : grant.role]) == toset([
      "roles/browser", "roles/iam.securityReviewer", "roles/container.viewer", "roles/compute.viewer",
      "roles/cloudsql.viewer", "roles/run.viewer", "roles/logging.viewer", "roles/monitoring.viewer",
      "roles/serviceusage.serviceUsageViewer", "roles/privilegedaccessmanager.viewer"
    ]) && alltrue([for grant in google_project_iam_member.human_read : grant.member == "user:operator@reserved.example"])
    error_message = "Daily access must remain read-only, without impersonation or secret payload access."
  }
}

run "pam_agent_is_organization_identity_scoped_to_prod" {
  command = plan
  plan_options { target = [google_project_iam_member.human_pam_service_agent] }
  assert {
    condition = (
      google_project_iam_member.human_pam_service_agent.project == "craftedsignal-prod" &&
      google_project_iam_member.human_pam_service_agent.member == "serviceAccount:service-org-123456789012@gcp-sa-pam.iam.gserviceaccount.com" &&
      google_project_iam_member.human_pam_service_agent.role == "roles/privilegedaccessmanager.serviceAgent" &&
      google_project_service.human_pam.disable_on_destroy == false
    )
    error_message = "PAM must use the organization agent with a project-only grant and preserve the API during recovery."
  }
}

run "adoption_stage_preserves_existing_owner" {
  command = plan
  override_resource {
    target = google_project_iam_member.human_owner_migration[0]
    values = {
      id = "craftedsignal-prod/roles/owner/user:operator@reserved.example"
    }
  }
  plan_options { target = [google_project_iam_member.human_owner_migration] }
  assert {
    condition = (
      var.human_owner_migration_adopt && length(google_project_iam_member.human_owner_migration) == 1 &&
      google_project_iam_member.human_owner_migration[0].role == "roles/owner" &&
      google_project_iam_member.human_owner_migration[0].member == "user:operator@reserved.example"
    )
    error_message = "The import/adoption stage must preserve the existing recovery identity until PAM is proven."
  }
}

run "reject_project_without_organization" {
  command = plan
  override_data {
    target = data.google_project.current
    values = { org_id = "", number = "987654321098" }
  }
  plan_options { target = [google_project_iam_member.human_pam_service_agent] }
  expect_failures = [google_project_iam_member.human_pam_service_agent]
}

run "automation_can_reconcile_pam_without_human_owner" {
  command = plan
  plan_options { target = [google_project_iam_member.human_pam_terraform_admin] }
  assert {
    condition = (
      google_project_iam_member.human_pam_terraform_admin.project == "craftedsignal-prod" &&
      google_project_iam_member.human_pam_terraform_admin.role == "roles/privilegedaccessmanager.admin" &&
      google_project_iam_member.human_pam_terraform_admin.member == "serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"
    )
    error_message = "The existing production Terraform service account must manage project PAM after removing human Owner."
  }
}

run "reject_missing_private_operator" {
  command = plan
  variables { human_operator_email = "" }
  plan_options { target = [google_project_iam_member.human_read] }
  expect_failures = [var.human_operator_email]
}

run "reject_invalid_gmail_delegated_subject" {
  command = plan
  variables { gmail_delegated_subject = "not-an-email" }
  plan_options { target = [module.feed_notifier.google_cloud_run_v2_service.notifier] }
  expect_failures = [var.gmail_delegated_subject]
}

# Legacy backend access is managed and tested in the shared environment.
run "production_terraform_owns_only_its_dedicated_state_bucket" {
  command = plan
  plan_options { target = [google_storage_bucket_iam_member.terraform_state_bucket_admin] }
  assert {
    condition = (
      google_storage_bucket_iam_member.terraform_state_bucket_admin.bucket == "craftedsignal-tfstate-prod-589210153874" &&
      google_storage_bucket_iam_member.terraform_state_bucket_admin.role == "roles/storage.admin" &&
      google_storage_bucket_iam_member.terraform_state_bucket_admin.member == "serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"
    )
    error_message = "Production Terraform must administer its own dedicated state bucket."
  }
}
