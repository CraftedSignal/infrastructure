# Offline test stand-in. Production uses modules/ephemeral_inputs instead.
variable "project_id" {
  type = string
}

output "google_access_token" {
  value     = "test-only-token-${var.project_id}"
  sensitive = true
  ephemeral = true
}

output "slack_webhook_token" {
  value     = "test-only-token"
  sensitive = true
  ephemeral = true
}

output "error_reporting_slack_webhook" {
  value     = "test-only-token"
  sensitive = true
  ephemeral = true
}
