output "security_policy_id" {
  description = "ID of the shared Cloud Armor security policy."
  value       = google_compute_security_policy.shared.id
}

output "security_policy_name" {
  description = "Name of the shared Cloud Armor security policy."
  value       = google_compute_security_policy.shared.name
}

output "app_recaptcha_site_key" {
  description = "Existing application session-token site key, retained across the state move."
  value       = google_recaptcha_enterprise_key.app.name
}

output "feed_recaptcha_site_key" {
  description = "Existing notifier action-token site key, retained across the state move."
  value       = google_recaptcha_enterprise_key.notifier.name
}

output "app_challenge_recaptcha_site_key" {
  description = "Challenge-page site key used by the policy's GOOGLE_RECAPTCHA redirect action."
  value       = google_recaptcha_enterprise_key.app_challenge.name
}
