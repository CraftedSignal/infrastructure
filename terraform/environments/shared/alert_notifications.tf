# This native channel is authenticated outside Terraform. The provider cannot
# safely update a Slack channel with an omitted or API-obscured credential.
# Keep credential access outside the shared controller; manage policy routes.
data "google_monitoring_notification_channel" "shared_alerts" {
  project      = var.project_id
  display_name = "Slack shared alerts (#alerts-prod)"
  type         = "slack"
  labels       = { channel_name = "alerts-prod" }

  lifecycle {
    postcondition {
      condition     = self.enabled && self.type == "slack" && lookup(self.labels, "channel_name", "") == "alerts-prod"
      error_message = "Shared alerts require the enabled native Slack channel to the established alerts-prod destination."
    }
  }
}
