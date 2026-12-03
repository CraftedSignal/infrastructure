ephemeral "google_client_config" "default" {}

ephemeral "google_secret_manager_secret_version" "slack_webhook" {
  secret  = "slack-webhook-token"
  project = var.project_id
  version = "2"
}

ephemeral "google_secret_manager_secret_version" "error_reporting_slack_webhook" {
  secret  = "error-reporting-slack-webhook-prod"
  project = var.project_id
  version = "1"
}
