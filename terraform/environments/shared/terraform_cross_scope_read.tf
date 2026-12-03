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
