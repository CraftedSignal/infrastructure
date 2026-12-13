resource "google_monitoring_notification_channel" "incident_email" {
  project      = var.project_id
  display_name = "Production incident email"
  type         = "email"
  # Retain the identity for state compatibility; incident delivery uses Slack.
  enabled = false
  labels = {
    email_address = "help@craftedsignal.io"
  }
}
