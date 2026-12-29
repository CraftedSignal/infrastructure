# Dedicated inventory authentication; does not enable APIs or invoke a scan.
module "runtime_security_iam" {
  source = "../../../tools/runtime-security/terraform"

  shared_project_id                      = var.project_id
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

# Canonical state migration: keep shared ownership without re-importing its
# objects. The child removes only legacy instances not moved here. Terraform
# 1.15 cannot remove a single indexed instance with a removed block.
moved {
  from = module.runtime_security_iam.google_project_iam_custom_role.inventory["craftedsignal-shared"]
  to   = module.runtime_security_iam.module.shared_project_iam.google_project_iam_custom_role.inventory
}
moved {
  from = module.runtime_security_iam.google_project_iam_member.inventory["craftedsignal-shared"]
  to   = module.runtime_security_iam.module.shared_project_iam.google_project_iam_member.inventory
}
