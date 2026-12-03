# terraform/modules/downloads/outputs.tf

output "service_url" {
  description = "Cloud Run *.run.app URL of the download gate (private: ingress is load balancer only). Empty until an image is pinned."
  value       = local.deploy_service ? google_cloud_run_v2_service.downloads[0].uri : ""
}

output "service_name" {
  description = "Cloud Run service name."
  value       = local.service_name
}

output "lb_url" {
  description = "Public HTTPS URL via the Cloud Armor-fronted load balancer."
  value       = "https://${var.domain}"
}

output "load_balancer_ip" {
  description = "Global static IP for the LB. Point a DNS A record at this for var.domain. Empty until an image is pinned."
  value       = local.deploy_service ? google_compute_global_address.downloads[0].address : ""
}

output "service_account_email" {
  description = "Runtime service account of the download gate."
  value       = google_service_account.downloads.email
}

output "github_app_private_key_secret_id" {
  description = "Secret Manager ID for the releases GitHub App private key; its versions are added out of band."
  value       = google_secret_manager_secret.github_app_private_key.secret_id
}

output "licenses_github_app_private_key_secret_id" {
  description = "Secret Manager ID for the licenses GitHub App private key; its versions are added out of band."
  value       = google_secret_manager_secret.licenses_github_app_private_key.secret_id
}

output "firestore_database" {
  description = "Name of the download gate's Firestore database."
  value       = google_firestore_database.downloads.name
}
