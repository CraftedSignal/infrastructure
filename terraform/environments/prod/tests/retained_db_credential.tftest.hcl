mock_provider "google" { override_during = plan }
mock_provider "random" { override_during = plan }
mock_provider "kubernetes" { override_during = plan }
mock_provider "helm" { override_during = plan }
mock_provider "helm" {
  alias           = "application"
  override_during = plan
}
mock_provider "cloudflare" { override_during = plan }
mock_provider "time" { override_during = plan }

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "test-token"
}

run "retain_existing_application_database_credential" {
  command = plan
  override_module {
    target = module.ephemeral_inputs
    outputs = {
      google_access_token           = "test-token"
      slack_webhook_token           = "test-token"
      error_reporting_slack_webhook = "test-token"
    }
  }
  plan_options { target = [random_password.app_db] }

  assert {
    condition     = random_password.app_db.length == 32 && random_password.app_db.special
    error_message = "Keep the existing application DB credential until its use and recovery path are verified."
  }
}

run "audit_services_are_read_from_existing_shared_ownership" {
  command = plan
  override_module {
    target = module.ephemeral_inputs
    outputs = {
      google_access_token           = "test-token"
      slack_webhook_token           = "test-token"
      error_reporting_slack_webhook = "test-token"
    }
  }
  override_data {
    target = data.google_project_service.state_bucket_audit["logging.googleapis.com"]
    values = { id = "craftedsignal-prod/logging.googleapis.com" }
  }
  override_data {
    target = data.google_project_service.state_bucket_audit["monitoring.googleapis.com"]
    values = { id = "craftedsignal-prod/monitoring.googleapis.com" }
  }
  plan_options { target = [data.google_project_service.state_bucket_audit] }

  assert {
    condition     = length(data.google_project_service.state_bucket_audit) == 2
    error_message = "The production audit setup must read the APIs already managed by the shared root."
  }
}
