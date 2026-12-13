variables {
  project_id                  = "craftedsignal-shared-test"
  prod_project_id             = "craftedsignal-prod-test"
  org_id                      = "123456789012"
  billing_account             = "000000-000000-000000"
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
}

mock_provider "google" {
  override_during = plan
  override_resource {
    target = google_service_account.terraform
    values = { email = "sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com" }
  }
  override_resource {
    target = google_project_iam_custom_role.terraform_tag_metadata
    values = { id = "projects/craftedsignal-shared-test/roles/terraformTagMetadata" }
  }
  override_resource {
    target = google_organization_iam_custom_role.terraform_billing_metadata
    values = { id = "organizations/123456789012/roles/terraformBillingMetadata" }
  }
}

run "terraform_has_narrow_cross_scope_refresh_permissions" {
  command = plan
  plan_options {
    target = [
      google_organization_iam_member.terraform_access_policy_reader,
      google_project_iam_member.terraform_prod_project_reader,
      google_project_iam_custom_role.terraform_prod_service_usage_reader,
      google_project_iam_member.terraform_prod_service_usage_reader,
      google_project_iam_custom_role.terraform_prod_topic_metadata,
      google_project_iam_member.terraform_prod_topic_metadata,
      google_project_iam_custom_role.terraform_prod_secret_metadata,
      google_project_iam_member.terraform_prod_secret_metadata,
      google_project_iam_custom_role.terraform_tag_metadata,
      google_project_iam_member.terraform_tag_metadata,
      google_organization_iam_custom_role.terraform_billing_metadata,
      google_billing_account_iam_member.terraform_billing_metadata,
    ]
  }
  assert {
    condition = alltrue([
      google_organization_iam_member.terraform_access_policy_reader.role == "roles/accesscontextmanager.policyReader",
      google_project_iam_member.terraform_prod_project_reader.project == "craftedsignal-prod-test",
      google_project_iam_member.terraform_prod_project_reader.role == "roles/browser",
      toset(google_project_iam_custom_role.terraform_prod_service_usage_reader.permissions) == toset(["serviceusage.services.get", "serviceusage.services.list"]),
      google_project_iam_member.terraform_prod_service_usage_reader.project == "craftedsignal-prod-test",
      google_project_iam_member.terraform_prod_service_usage_reader.member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
      toset(google_project_iam_custom_role.terraform_prod_topic_metadata.permissions) == toset(["pubsub.topics.get", "pubsub.topics.getIamPolicy", "pubsub.subscriptions.get", "pubsub.subscriptions.getIamPolicy"]),
      google_project_iam_member.terraform_prod_topic_metadata.project == "craftedsignal-prod-test",
      google_project_iam_member.terraform_prod_topic_metadata.member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
      toset(google_project_iam_custom_role.terraform_prod_secret_metadata.permissions) == toset(["secretmanager.secrets.get"]),
      google_project_iam_member.terraform_prod_secret_metadata.project == "craftedsignal-prod-test",
      google_project_iam_member.terraform_prod_secret_metadata.member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
      toset(google_project_iam_custom_role.terraform_tag_metadata.permissions) == toset(["resourcemanager.hierarchyNodes.listEffectiveTags"]),
      google_project_iam_member.terraform_tag_metadata.role == google_project_iam_custom_role.terraform_tag_metadata.id,
      toset(google_organization_iam_custom_role.terraform_billing_metadata.permissions) == toset(["billing.accounts.get", "billing.accounts.getIamPolicy", "billing.budgets.get"]),
      google_billing_account_iam_member.terraform_billing_metadata.billing_account_id == "000000-000000-000000",
      google_billing_account_iam_member.terraform_billing_metadata.role == google_organization_iam_custom_role.terraform_billing_metadata.id,
      google_billing_account_iam_member.terraform_billing_metadata.member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
    ])
    error_message = "The shared Terraform identity gets only the cross-scope reads needed for refresh."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
