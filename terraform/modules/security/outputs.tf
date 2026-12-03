# gcp-infrastructure/terraform/modules/security/outputs.tf
output "gke_node_service_account_email" {
  description = "GKE node service account email"
  value       = google_service_account.gke_node.email
}

output "app_service_account_email" {
  description = "App service account email"
  value       = google_service_account.app.email
}

output "temporal_service_account_email" {
  description = "Temporal service account email"
  value       = google_service_account.temporal.email
}

output "worker_service_account_email" {
  description = "Worker service account email"
  value       = google_service_account.worker.email
}

output "deploy_service_account_email" {
  description = "Deploy service account email"
  value       = google_service_account.deploy.email
}

output "app_deploy_service_account_email" {
  description = "Namespace-scoped application deploy service account email"
  value       = google_service_account.app_deploy.email
}

output "ti_bot_service_account_email" {
  description = "Threat Bot service account email"
  value       = google_service_account.ti_bot.email
}

output "key_broker_service_account_email" {
  description = "Application encryption key-broker service account email"
  value       = local.key_broker_service_account_email
}

output "kms_key_ring_id" {
  description = "KMS key ring that holds the environment's keys"
  value       = google_kms_key_ring.main.id
}

output "cloudsql_kms_key_id" {
  description = "KMS key ID for Cloud SQL encryption"
  value       = google_kms_crypto_key.cloudsql.id
}

output "gke_secrets_kms_key_id" {
  description = "KMS key ID for GKE secrets encryption"
  value       = google_kms_crypto_key.gke_secrets.id
}

output "storage_kms_key_id" {
  description = "KMS key ID for GCS encryption"
  value       = google_kms_crypto_key.storage.id
}

output "platform_kek_kms_key_id" {
  description = "KMS key ID for wrapping application-level tenant data-encryption keys"
  value       = google_kms_crypto_key.platform_kek.id
}

output "attestor_kms_key_id" {
  description = "KMS key ID for Binary Authorization attestation signing"
  value       = google_kms_crypto_key.attestor.id
}

output "attestor_name" {
  description = "Binary Authorization attestor name"
  value       = google_binary_authorization_attestor.build.name
}

output "attestor_kms_key_version" {
  description = "KMS key version ID for signing attestations"
  value       = data.google_kms_crypto_key_version.attestor_public_key.id
}

output "attestor_note_id" {
  description = "Container Analysis note ID for the attestor"
  value       = google_container_analysis_note.attestor.id
}

output "terraform_service_account_email" {
  description = "Terraform service account email"
  value       = google_service_account.terraform.email
}

output "confidential_space_workload_identity_pool_name" {
  description = "Confidential Space Workload Identity Pool name for attested encryption-key access, if enabled"
  value       = try(google_iam_workload_identity_pool.confidential_space[0].name, null)
}

output "confidential_space_workload_identity_provider_name" {
  description = "Confidential Space Workload Identity Provider name for attested encryption-key access, if enabled"
  value       = try(google_iam_workload_identity_pool_provider.confidential_space[0].name, null)
}
