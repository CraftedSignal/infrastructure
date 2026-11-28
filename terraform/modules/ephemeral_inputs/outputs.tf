output "google_access_token" {
  value     = ephemeral.google_client_config.default.access_token
  sensitive = true
  ephemeral = true
}

output "slack_webhook_token" {
  value     = ephemeral.google_secret_manager_secret_version.slack_webhook.secret_data
  sensitive = true
  ephemeral = true
}

output "error_reporting_slack_webhook" {
  value     = ephemeral.google_secret_manager_secret_version.error_reporting_slack_webhook.secret_data
  sensitive = true
  ephemeral = true
}