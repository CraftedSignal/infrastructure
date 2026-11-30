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
