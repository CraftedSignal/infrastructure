resource "google_monitoring_notification_channel" "incident_email" {
  project      = var.project_id
  display_name = "Production incident email"
  type         = "email"
  labels = {
    email_address = "help@craftedsignal.io"
  }
}
