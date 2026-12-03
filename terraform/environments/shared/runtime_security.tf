# Dedicated inventory authentication; does not enable APIs or invoke a scan.
module "runtime_security_iam" {
  source = "../../../tools/runtime-security/terraform"

  shared_project_id                      = var.project_id
  prod_project_id                        = var.prod_project_id
  prod_project_number                    = google_project.prod.number
  region                                 = var.region
  infrastructure_rebuild_cutover_enabled = var.infrastructure_rebuild_cutover_enabled
  public_identity_prepared               = var.public_identity_prepared
  public_identity_enabled                = var.public_identity_enabled
}

output "runtime_security_workload_identity_provider" {
  value = module.runtime_security_iam.workload_identity_provider
}

output "runtime_security_service_account_email" {
  value = module.runtime_security_iam.service_account_email
}
