# Dedicated inventory authentication; does not enable APIs or invoke a scan.
module "runtime_security_iam" {
  source = "../../../tools/runtime-security/terraform"

  shared_project_id   = var.project_id
  prod_project_id     = var.prod_project_id
  prod_project_number = google_project.prod.number
  region              = var.region
}

output "runtime_security_workload_identity_provider" {
  value = module.runtime_security_iam.workload_identity_provider
}

output "runtime_security_service_account_email" {
  value = module.runtime_security_iam.service_account_email
}
