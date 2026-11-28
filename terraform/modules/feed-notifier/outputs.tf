# gcp-infrastructure/terraform/modules/feed-notifier/outputs.tf

output "service_url" {
  description = "Public Cloud Run URL for the notifier API (always populated; the *.run.app URL)."
  value       = google_cloud_run_v2_service.notifier.uri
}

output "service_name" {
  description = "Cloud Run service name, used by the monitoring module to filter service metrics."
  value       = google_cloud_run_v2_service.notifier.name
}

output "lb_url" {
  description = "Public HTTPS URL via the Cloud Armor-fronted load balancer (only set when var.domain is non-empty)."
  value       = var.domain == "" ? "" : "https://${var.domain}"
}

output "global_ip" {
  description = "Global static IP for the LB. Point a DNS A record at this for var.domain."
  value       = local.use_lb ? google_compute_global_address.notifier[0].address : ""
}

output "recaptcha_site_key" {
  description = "reCAPTCHA Enterprise site key for client-side integration."
  value       = local.use_lb ? local.recaptcha_site_key : ""
}

output "service_account_email" {
  description = "Runtime service account; grant artifact registry reader, etc."
  value       = google_service_account.notifier.email
}

output "dispatch_token_secret_id" {
  description = "Secret Manager ID for the dispatch bearer token — set out-of-band, then mirror into the threat-feed GH Actions secret."
  value       = google_secret_manager_secret.dispatch_token.secret_id
}
