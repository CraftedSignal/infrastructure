variables {
  project_id                  = "craftedsignal-shared-test"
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
    target = google_project_iam_custom_role.terraform_service_account_metadata
    values = { id = "projects/craftedsignal-shared-test/roles/terraformServiceAccountMetadata" }
  }
}

run "terraform_can_read_service_account_metadata_only" {
  command = plan
  plan_options {
    target = [
      google_project_iam_custom_role.terraform_service_account_metadata,
      google_project_iam_member.terraform_service_account_metadata,
    ]
  }
  assert {
    condition = alltrue([
      toset(google_project_iam_custom_role.terraform_service_account_metadata.permissions) == toset(["iam.serviceAccounts.get", "iam.serviceAccounts.getIamPolicy"]),
      google_project_iam_member.terraform_service_account_metadata.role == google_project_iam_custom_role.terraform_service_account_metadata.id,
      google_project_iam_member.terraform_service_account_metadata.member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
    ])
    error_message = "The shared Terraform identity gets only service account metadata read access."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
