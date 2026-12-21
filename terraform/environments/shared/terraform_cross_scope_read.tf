# Shared Terraform manages the access policy at organization scope and the
# production project, so its refresh needs read-only access to both.
resource "google_organization_iam_member" "terraform_access_policy_reader" {
  org_id = var.org_id
  role   = "roles/accesscontextmanager.policyReader"
  member = "serviceAccount:${google_service_account.terraform.email}"
}

resource "google_project_iam_member" "terraform_prod_project_reader" {
  project = var.prod_project_id
  role    = "roles/browser"
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# Provider refresh queries effective project tags even when Terraform does not
# manage tags. Grant only the read needed to avoid denied audit events.
resource "google_project_iam_custom_role" "terraform_tag_metadata" {
  project     = var.project_id
  role_id     = "terraformTagMetadata"
  title       = "Terraform effective tag reader"
  description = "Read effective shared-project tags during Terraform refresh."
  permissions = ["resourcemanager.hierarchyNodes.listEffectiveTags"]
}

resource "google_project_iam_member" "terraform_tag_metadata" {
  project = var.project_id
  role    = google_project_iam_custom_role.terraform_tag_metadata.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# A billing-account-scoped organization custom role reads the managed billing
# IAM and budget metadata without permitting payment, IAM, or budget changes.
resource "google_organization_iam_custom_role" "terraform_billing_metadata" {
  org_id      = var.org_id
  role_id     = "terraformBillingMetadata"
  title       = "Terraform billing metadata reader"
  description = "Read billing account IAM and budget metadata during Terraform refresh."
  permissions = ["billing.accounts.get", "billing.accounts.getIamPolicy", "billing.budgets.get"]
}

resource "google_billing_account_iam_member" "terraform_billing_metadata" {
  billing_account_id = var.billing_account
  role               = google_organization_iam_custom_role.terraform_billing_metadata.id
  member             = "serviceAccount:${google_service_account.terraform.email}"
}

# Refreshing production's managed service-enable resources requires listing
# enabled services, but does not require the ability to enable or disable them.
resource "google_project_iam_custom_role" "terraform_prod_service_usage_reader" {
  project     = var.prod_project_id
  role_id     = "terraformProdServiceUsageReader"
  title       = "Terraform production service usage reader"
  description = "Read enabled production services during Terraform refresh."
  permissions = ["serviceusage.services.get", "serviceusage.services.list"]
}

resource "google_project_iam_member" "terraform_prod_service_usage_reader" {
  project = var.prod_project_id
  role    = google_project_iam_custom_role.terraform_prod_service_usage_reader.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# Refresh production topic and subscription configuration without message access.
resource "google_project_iam_custom_role" "terraform_prod_topic_metadata" {
  project     = var.prod_project_id
  role_id     = "terraformProdTopicMetadata"
  title       = "Terraform production Pub/Sub metadata reader"
  description = "Read production Pub/Sub topic and subscription metadata during Terraform refresh."
  permissions = ["pubsub.topics.get", "pubsub.topics.getIamPolicy", "pubsub.subscriptions.get", "pubsub.subscriptions.getIamPolicy"]
}

resource "google_project_iam_member" "terraform_prod_topic_metadata" {
  project = var.prod_project_id
  role    = google_project_iam_custom_role.terraform_prod_topic_metadata.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# Refresh managed secret configuration without accessing secret versions.
resource "google_project_iam_custom_role" "terraform_prod_secret_metadata" {
  project     = var.prod_project_id
  role_id     = "terraformProdSecretMetadata"
  title       = "Terraform production secret metadata reader"
  description = "Read production secret metadata during Terraform refresh."
  permissions = ["secretmanager.secrets.get"]
}

resource "google_project_iam_member" "terraform_prod_secret_metadata" {
  project = var.prod_project_id
  role    = google_project_iam_custom_role.terraform_prod_secret_metadata.id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# These existing containers are shared-owned. Keep their static IDs independent
# of the managed resources so their scoped grants can precede metadata updates.
locals {
  terraform_managed_prod_secret_ids = {
    slack_webhook = "slack-webhook-token"
    license_key   = "craftedsignal-license-key"
  }
}

resource "google_project_iam_custom_role" "terraform_prod_managed_secret_update" {
  project     = var.prod_project_id
  role_id     = "terraformProdManagedSecretUpdate"
  title       = "Terraform shared-owned production secret metadata updater"
  description = "Update metadata only on the two shared-owned production secret containers."
  permissions = ["secretmanager.secrets.getIamPolicy", "secretmanager.secrets.update"]
}

# An authorized operator bootstraps this role and these existing-secret grants.
# CI has neither role administration nor secrets.setIamPolicy authority.
resource "google_secret_manager_secret_iam_member" "terraform_prod_managed_secret_update" {
  for_each = toset(values(local.terraform_managed_prod_secret_ids))

  project   = var.prod_project_id
  secret_id = each.value
  role      = google_project_iam_custom_role.terraform_prod_managed_secret_update.id
  member    = "serviceAccount:${google_service_account.terraform.email}"
}

variable "adopt_shared_metadata_bindings" {
  description = "Adopt the exact operator-bootstrapped metadata role and two secret bindings during controlled shared plans; grants no role or IAM administration."
  type        = bool
  default     = false
}

# The controlled shared workflow enables these imports after operator bootstrap.
# CI adopts metadata using its role/secret IAM reads, without creating grants.
import {
  for_each = var.adopt_shared_metadata_bindings ? { updater = "projects/${var.prod_project_id}/roles/terraformProdManagedSecretUpdate" } : {}
  to       = google_project_iam_custom_role.terraform_prod_managed_secret_update
  id       = each.value
}

import {
  for_each = var.adopt_shared_metadata_bindings ? toset(values(local.terraform_managed_prod_secret_ids)) : toset([])
  to       = google_secret_manager_secret_iam_member.terraform_prod_managed_secret_update[each.value]
  id       = "projects/${var.prod_project_id}/secrets/${each.value} projects/${var.prod_project_id}/roles/terraformProdManagedSecretUpdate serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
}
