output "policies" {
  description = "The change alert policies by key."
  value       = google_monitoring_alert_policy.change
}
