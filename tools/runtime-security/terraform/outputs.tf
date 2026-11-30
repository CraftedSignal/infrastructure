output "service_account_email" {
  description = "Dedicated read-only scanner identity for the workflow and Kubernetes RBAC."
  value       = google_service_account.scanner.email
}

output "workload_identity_provider" {
  description = "Set RUNTIME_SECURITY_WIF_PROVIDER to this provider resource name after reviewed application."
  value       = google_iam_workload_identity_pool_provider.scanner.name
}

output "federated_subject" {
  description = "Dedicated workflow subject for a separately reviewed VPC Service Controls ingress rule."
  value       = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.scanner.name}/subject/repo:CraftedSignal/infrastructure:ref:refs/heads/main"
}
