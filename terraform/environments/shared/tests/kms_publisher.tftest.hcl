mock_provider "google" {
  override_during = plan

  override_resource {
    target = google_service_account.kms_publish
    values = {
      email = "sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_artifact_registry_repository.containers
    values = { name = "craftedsignal" }
  }

  override_resource {
    target = google_iam_workload_identity_pool.github
    values = { name = "projects/671785339580/locations/global/workloadIdentityPools/github-actions" }
  }
}
mock_provider "time" {}

variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
  operator_access_cidrs       = ["198.51.100.10/32"]
  project_id                  = "craftedsignal-shared"
  org_id                      = "123456789"
  billing_account             = "ABCDEF-123456-ABCDEF"
  prod_project_id             = "craftedsignal-prod"
  enable_billing_export_view  = false
}

run "kms_publisher_is_repository_scoped_and_keyless" {
  command = plan
  plan_options {
    target = [
      google_service_account.kms_publish,
      google_artifact_registry_repository_iam_member.kms_publish_writer,
      google_service_account_iam_member.kms_publish_workload_identity,
    ]
  }

  assert {
    condition = alltrue([
      google_service_account.kms_publish.account_id == "sa-kms-publish",
      google_service_account_iam_member.kms_publish_workload_identity.member == "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-kms-version-cleanup.yml@refs/heads/main",
      google_service_account_iam_member.kms_publish_workload_identity.service_account_id == google_service_account.kms_publish.name,
      google_service_account_iam_member.kms_publish_workload_identity.role == "roles/iam.workloadIdentityUser",
      google_artifact_registry_repository_iam_member.kms_publish_writer.repository == "craftedsignal",
      google_artifact_registry_repository_iam_member.kms_publish_writer.role == "roles/artifactregistry.writer",
      google_artifact_registry_repository_iam_member.kms_publish_writer.member == "serviceAccount:sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com",
    ])
    error_message = "KMS publication must use a dedicated workflow-bound registry writer without Terraform administration."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
