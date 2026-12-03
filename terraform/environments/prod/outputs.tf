# gcp-infrastructure/terraform/environments/prod/outputs.tf
output "gke_cluster_name" {
  description = "GKE cluster name"
  value       = module.platform.cluster_name
}

output "gke_cluster_endpoint" {
  description = "GKE cluster endpoint"
  value       = module.platform.cluster_endpoint
  sensitive   = true
}

output "cloudsql_instance_connection_name" {
  description = "Cloud SQL instance connection name"
  value       = module.platform.cloudsql_instance_connection_name
}

output "cloudsql_private_ip" {
  description = "Cloud SQL private IP"
  value       = module.platform.cloudsql_private_ip_address
}

output "deploy_service_account" {
  description = "Deploy service account email"
  value       = module.security.deploy_service_account_email
}

output "app_service_account" {
  description = "App service account email"
  value       = module.security.app_service_account_email
}

output "key_broker_service_account" {
  description = "Application encryption key-broker service account email"
  value       = module.security.key_broker_service_account_email
}

output "platform_kek_kms_key_id" {
  description = "KMS key ID for wrapping application-level tenant data-encryption keys"
  value       = module.security.platform_kek_kms_key_id
}

output "confidential_space_workload_identity_pool_name" {
  description = "Confidential Space Workload Identity Pool name for customer KMS IAM grants"
  value       = module.security.confidential_space_workload_identity_pool_name
}

output "confidential_space_workload_identity_provider_name" {
  description = "Confidential Space Workload Identity Provider name for attested key access"
  value       = module.security.confidential_space_workload_identity_provider_name
}

output "cloud_armor_policy_name" {
  description = "Cloud Armor security policy name (for BackendConfig)"
  value       = module.shared_waf.security_policy_name
}

output "recaptcha_site_key" {
  description = "reCAPTCHA Enterprise site key (for frontend integration)"
  value       = module.shared_waf.app_recaptcha_site_key
}

output "app_global_ip" {
  description = "Global static IP address for the app"
  value       = google_compute_global_address.app.address
}

output "nat_egress_ip" {
  description = "Static egress IP for customers to allowlist"
  value       = module.networking.nat_egress_ip
}

output "feed_notifier_url" {
  description = "Cloud Run *.run.app URL for the notifier (private when LB is in front)."
  value       = module.feed_notifier.service_url
}

output "feed_notifier_lb_url" {
  description = "Public HTTPS URL via the Cloud Armor-fronted LB (when domain is set)."
  value       = module.feed_notifier.lb_url
}

output "feed_notifier_global_ip" {
  description = "Global static IP for the LB. Point a DNS A record for the domain at this address."
  value       = module.feed_notifier.global_ip
}

output "feed_notifier_recaptcha_site_key" {
  description = "reCAPTCHA Enterprise site key for the Hugo subscribe form."
  value       = module.shared_waf.feed_recaptcha_site_key
}

output "feed_notifier_dispatch_token_secret_id" {
  description = "Secret Manager ID for the notifier's dispatch bearer token (set out-of-band, then mirror to GH Actions secret)."
  value       = module.feed_notifier.dispatch_token_secret_id
}

output "downloads_url" {
  description = "Cloud Run *.run.app URL for the download gate (private: ingress is load balancer only). Empty until an image is pinned."
  value       = var.enable_downloads ? module.downloads[0].service_url : null
}

output "downloads_lb_url" {
  description = "Public HTTPS URL of the download gate via the Cloud Armor-fronted LB."
  value       = var.enable_downloads ? module.downloads[0].lb_url : null
}

output "downloads_global_ip" {
  description = "Global static IP for the download gate's LB; its Cloudflare A record is managed here. Empty until an image is pinned."
  value       = var.enable_downloads ? module.downloads[0].load_balancer_ip : null
}

output "downloads_service_account" {
  description = "Runtime service account of the download gate."
  value       = var.enable_downloads ? module.downloads[0].service_account_email : null
}

output "downloads_github_app_private_key_secret_id" {
  description = "Secret Manager ID for the releases GitHub App private key (set out-of-band)."
  value       = var.enable_downloads ? module.downloads[0].github_app_private_key_secret_id : null
}

output "downloads_licenses_github_app_private_key_secret_id" {
  description = "Secret Manager ID for the licenses GitHub App private key (set out-of-band)."
  value       = var.enable_downloads ? module.downloads[0].licenses_github_app_private_key_secret_id : null
}
