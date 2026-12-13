variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
}

mock_provider "google" {
  override_during = plan
  mock_resource "google_artifact_registry_repository" {
    defaults = {
      name     = "craftedsignal"
      location = "europe-west1"
    }
  }
}

run "ti_deploy_can_pull_only_the_shared_container_repository" {
  command = plan

  variables {
    operator_access_cidrs = ["198.51.100.10/32"]
    project_id            = "craftedsignal-shared-test"
    prod_project_id       = "craftedsignal-prod-test"
    org_id                = "123456789012"
    billing_account       = "000000-000000-000000"
  }

  plan_options {
    target = [google_artifact_registry_repository_iam_member.ti_bot_deploy_reader]
  }

  assert {
    condition = alltrue([
      google_artifact_registry_repository_iam_member.ti_bot_deploy_reader.project == "craftedsignal-shared-test",
      google_artifact_registry_repository_iam_member.ti_bot_deploy_reader.repository == google_artifact_registry_repository.containers.name,
      google_artifact_registry_repository_iam_member.ti_bot_deploy_reader.role == "roles/artifactregistry.reader",
      google_artifact_registry_repository_iam_member.ti_bot_deploy_reader.member == "serviceAccount:sa-deploy-prod@craftedsignal-prod-test.iam.gserviceaccount.com",
    ])
    error_message = "TI deployment must use its dedicated production identity and read-only access to the shared image repository."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
