# Production's existing Terraform provisioner owns production role lifecycle.
# Shared Terraform retains scanner identity/WIF and shared-project image access.
module "runtime_security_iam" {
  source                        = "../../../tools/runtime-security/terraform/project-iam"
  project_id                    = var.project_id
  scanner_service_account_email = "sa-runtime-security@${var.shared_project_id}.iam.gserviceaccount.com"
  cluster = {
    name           = "craftedsignal-prod"
    location       = var.region
    project_number = data.google_project.current.number
  }
}

# Adopt the exact cloud objects detached with destroy=false by the shared
# root. Apply the reviewed shared handoff before applying this production plan.
import {
  to = module.runtime_security_iam.google_project_iam_custom_role.inventory
  id = "projects/${var.project_id}/roles/runtimeArtifactInventory"
}
import {
  to = module.runtime_security_iam.google_project_iam_member.inventory
  id = "${var.project_id} projects/${var.project_id}/roles/runtimeArtifactInventory serviceAccount:sa-runtime-security@${var.shared_project_id}.iam.gserviceaccount.com"
}
import {
  to = module.runtime_security_iam.google_project_iam_custom_role.cluster[0]
  id = "projects/${var.project_id}/roles/runtimeClusterConnect"
}
import {
  to = module.runtime_security_iam.google_project_iam_member.cluster[0]
  id = "${var.project_id} projects/${var.project_id}/roles/runtimeClusterConnect serviceAccount:sa-runtime-security@${var.shared_project_id}.iam.gserviceaccount.com runtime-inventory-cluster"
}
