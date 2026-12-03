# Read the existing cluster directly. Using module.platform's endpoint would
# pull its security/network dependency graph into an otherwise isolated plan.
data "google_container_cluster" "runtime_security" {
  project  = var.project_id
  location = var.region
  name     = "craftedsignal-prod"
}

provider "kubernetes" {
  alias = "runtime_security"
  host  = "https://${data.google_container_cluster.runtime_security.control_plane_endpoints_config[0].dns_endpoint_config[0].endpoint}"
  token = module.ephemeral_inputs.google_access_token
}

# Apply after the dedicated identity has been created in shared.
module "runtime_security_rbac" {
  source = "../../../tools/runtime-security/terraform/kubernetes"

  providers = {
    kubernetes = kubernetes.runtime_security
  }

  scanner_service_account_email = "sa-runtime-security@${var.shared_project_id}.iam.gserviceaccount.com"
}
