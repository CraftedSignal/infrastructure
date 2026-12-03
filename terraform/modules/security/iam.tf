# gcp-infrastructure/terraform/modules/security/iam.tf

# Service account for GKE nodes (least-privilege replacement for default compute SA)
resource "google_service_account" "gke_node" {
  account_id   = "gke-node-${var.environment}"
  display_name = "GKE Node SA (${var.environment})"
  description  = "Least-privilege service account for GKE nodes"
  project      = var.project_id
}

resource "google_project_iam_member" "gke_node" {
  for_each = toset([
    "roles/container.defaultNodeServiceAccount",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/monitoring.viewer",
    "roles/stackdriver.resourceMetadata.writer",
    "roles/artifactregistry.reader",
    "roles/autoscaling.metricsWriter",
  ])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.gke_node.email}"
}

# Service account for the application
resource "google_service_account" "app" {
  account_id   = "craftedsignal-app"
  display_name = "CraftedSignal Application"
  description  = "Service account for CraftedSignal app workload"
  project      = var.project_id
}

# Allow app and worker to write spans to Cloud Trace.
resource "google_project_iam_member" "app_cloudtrace" {
  project = var.project_id
  role    = "roles/cloudtrace.agent"
  member  = "serviceAccount:${google_service_account.app.email}"
}

resource "google_service_account_iam_member" "app_self_token_creator" {
  service_account_id = google_service_account.app.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.app.email}"
}

resource "google_project_iam_member" "worker_cloudtrace" {
  project = var.project_id
  role    = "roles/cloudtrace.agent"
  member  = "serviceAccount:${google_service_account.worker.email}"
}

resource "google_service_account_iam_member" "worker_self_token_creator" {
  service_account_id = google_service_account.worker.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.worker.email}"
}

# Service account for Temporal
resource "google_service_account" "temporal" {
  account_id   = "craftedsignal-temporal"
  display_name = "CraftedSignal Temporal"
  description  = "Service account for Temporal workflow engine"
  project      = var.project_id
}

# Service account for Temporal workers
resource "google_service_account" "worker" {
  account_id   = "craftedsignal-worker"
  display_name = "CraftedSignal Workers"
  description  = "Service account for CraftedSignal Temporal workers"
  project      = var.project_id
}

# The platform uses Vertex AI through the EU multi-region endpoint. GKE
# Workload Identity supplies renewable ADC tokens to both runtime identities.
resource "google_project_iam_member" "app_vertex_ai" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.app.email}"
}

resource "google_project_iam_member" "worker_vertex_ai" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.worker.email}"
}

resource "google_service_account" "key_broker" {
  count = local.create_key_broker_service_account ? 1 : 0

  account_id   = var.application_encryption.key_broker_service_account_id
  display_name = "CraftedSignal Key Broker"
  description  = "Broker identity for application-level tenant DEK unwraps"
  project      = var.project_id
}

# Workload Identity bindings for app/temporal/worker SAs
# NOTE: These require the GKE cluster to exist (creates the svc.id.goog pool).
# On first bootstrap, set enable_workload_identity_bindings = false, apply to
# create GKE, then set to true and re-apply.
resource "google_service_account_iam_member" "app_workload_identity" {
  count              = var.enable_workload_identity_bindings ? 1 : 0
  service_account_id = google_service_account.app.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[craftedsignal/craftedsignal]"
}

resource "google_service_account_iam_member" "temporal_workload_identity" {
  count              = var.enable_workload_identity_bindings ? 1 : 0
  service_account_id = google_service_account.temporal.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[temporal-system/temporal]"
}

resource "google_service_account_iam_member" "worker_workload_identity" {
  count              = var.enable_workload_identity_bindings ? 1 : 0
  service_account_id = google_service_account.worker.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[craftedsignal/craftedsignal-worker]"
}

resource "google_service_account_iam_member" "key_broker_workload_identity" {
  count = (
    var.enable_workload_identity_bindings &&
    var.application_encryption.enable_key_broker_workload_identity
  ) ? 1 : 0

  service_account_id = local.key_broker_service_account_name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[${var.application_encryption.key_broker_kubernetes_namespace}/${var.application_encryption.key_broker_kubernetes_service_name}]"
}

# Service account for Threat Bot (threat intelligence pipeline)
resource "google_service_account" "ti_bot" {
  account_id   = "ti-bot"
  display_name = "TI Bot"
  description  = "Service account for the threat intelligence bot (Vertex AI access)"
  project      = var.project_id
}

resource "google_project_iam_member" "ti_bot_vertex_ai" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.ti_bot.email}"
}

resource "google_service_account_iam_member" "ti_bot_workload_identity" {
  count              = var.enable_workload_identity_bindings ? 1 : 0
  service_account_id = google_service_account.ti_bot.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[ti-bot/ti-bot]"
}

# Service account for deployment (GitHub Actions)
resource "google_service_account" "deploy" {
  account_id   = "sa-deploy-${var.environment}"
  display_name = "Deploy Service Account (${var.environment})"
  description  = "Service account for GitHub Actions deployment"
  project      = var.project_id
}

# Dedicated identity for the application Helm release. Kubernetes object
# permissions live in a namespace RoleBinding; GCP IAM only admits the
# identity to the cluster API. The existing deploy identity remains isolated
# to the Threat Bot manifest workflow.
resource "google_service_account" "app_deploy" {
  account_id   = "sa-app-deploy-${var.environment}"
  display_name = "Application Deploy Service Account (${var.environment})"
  description  = "Keyless GitHub Actions identity for the CraftedSignal application Helm release"
  project      = var.project_id
}

# Custom role: Monitoring only
resource "google_project_iam_custom_role" "monitoring" {
  role_id     = "craftedsignalMonitoring"
  title       = "CraftedSignal Monitoring"
  description = "Read-only access to monitoring, logs, and pod status"
  project     = var.project_id
  permissions = [
    "monitoring.timeSeries.list",
    "monitoring.metricDescriptors.list",
    "monitoring.dashboards.get",
    "monitoring.dashboards.list",
    "monitoring.alertPolicies.list",
    "logging.logEntries.list",
    "logging.logs.list",
    "container.pods.list",
    "container.pods.get",
  ]
}

# Custom role: Developer on prod (read-only)
resource "google_project_iam_custom_role" "developer_prod" {
  count       = var.environment == "prod" ? 1 : 0
  role_id     = "craftedsignalDeveloperProd"
  title       = "CraftedSignal Developer (Prod)"
  description = "Read-only access on production environment"
  project     = var.project_id
  permissions = [
    "container.pods.list",
    "container.pods.get",
    "container.pods.getLogs",
    "container.deployments.list",
    "container.deployments.get",
    "container.services.list",
    "logging.logEntries.list",
    "monitoring.timeSeries.list",
  ]
}

# Custom role: SRE full access
resource "google_project_iam_custom_role" "sre" {
  role_id     = "craftedsignalSRE"
  title       = "CraftedSignal SRE"
  description = "Full operational access for SRE team"
  project     = var.project_id
  permissions = [
    "container.clusters.get",
    "container.clusters.list",
    "container.deployments.create",
    "container.deployments.delete",
    "container.deployments.get",
    "container.deployments.list",
    "container.deployments.update",
    "container.pods.delete",
    "container.pods.exec",
    "container.pods.get",
    "container.pods.getLogs",
    "container.pods.list",
    "container.pods.portForward",
    "container.services.get",
    "container.services.list",
    "cloudsql.instances.connect",
    "cloudsql.instances.get",
    "cloudsql.instances.list",
    "secretmanager.secrets.get",
    "secretmanager.secrets.list",
    # secretmanager.versions.access removed - use break-glass procedure for secret values
    "secretmanager.versions.get",
    "secretmanager.versions.list",
    "monitoring.timeSeries.list",
    "monitoring.dashboards.get",
    "monitoring.dashboards.list",
    "monitoring.alertPolicies.get",
    "monitoring.alertPolicies.list",
    "logging.logEntries.list",
    "logging.logs.list",
    "compute.networks.get",
    "compute.subnetworks.get",
  ]
}

# TI deployment uses namespace RBAC; IAM grants cluster discovery only.
resource "google_project_iam_custom_role" "deploy" {
  role_id     = "craftedsignalDeploy${title(var.environment)}"
  title       = "CraftedSignal Deploy (${var.environment})"
  description = "Cluster discovery only; TI resources are authorized by namespace-scoped Kubernetes RBAC"
  project     = var.project_id
  permissions = [
    "container.clusters.connect",
    "container.clusters.get",
  ]
}

resource "google_project_iam_custom_role" "app_deploy" {
  role_id     = "craftedsignalAppDeploy${title(var.environment)}"
  title       = "CraftedSignal Application Deploy (${var.environment})"
  description = "Cluster discovery only; application resources are authorized by namespace-scoped Kubernetes RBAC"
  project     = var.project_id
  permissions = [
    "container.clusters.connect",
    "container.clusters.get",
  ]
}

# Deploy service account permissions
resource "google_project_iam_member" "deploy_container" {
  project = var.project_id
  role    = google_project_iam_custom_role.deploy.id
  member  = "serviceAccount:${google_service_account.deploy.email}"
}

resource "google_project_iam_member" "app_deploy_container" {
  project = var.project_id
  role    = google_project_iam_custom_role.app_deploy.id
  member  = "serviceAccount:${google_service_account.app_deploy.email}"
}

# Preserve the historical resource address while isolating app deployment
# from Terraform administration and bot deployment with the signed workflow ref.
resource "google_service_account_iam_member" "app_deploy_environment_workload_identity" {
  service_account_id = google_service_account.app_deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${var.workload_identity_pool_name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-app.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_service_account_iam_member" "app_deploy_public_workload_identity" {
  count              = var.public_identity_prepared ? 1 : 0
  service_account_id = google_service_account.app_deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-app.yml@refs/heads/main"
}

resource "google_service_account_iam_member" "terraform_public_workload_identity" {
  count              = var.public_identity_prepared ? 1 : 0
  service_account_id = google_service_account.terraform.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-infra.yml@refs/heads/main"
}

resource "google_service_account_iam_member" "threat_bot_deploy_public_workload_identity" {
  count              = var.public_identity_prepared ? 1 : 0
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-threat-bot.yml@refs/heads/main"
}

# --- Terraform Service Account ---
# Dedicated SA for Terraform infrastructure management (replaces ad-hoc personal credentials)

resource "google_service_account" "terraform" {
  account_id   = "sa-terraform-${var.environment}"
  display_name = "Terraform Service Account (${var.environment})"
  description  = "Service account for Terraform infrastructure management"
  project      = var.project_id
}

# Predefined roles whose required permissions cannot all live in the custom
# provisioner role. Organization Policy Administrator is intentionally absent:
# Google only permits that role on organizations, so its tag-scoped bootstrap
# binding is managed outside this project-level module.
resource "google_project_iam_member" "terraform" {
  for_each = toset([
    "roles/iam.serviceAccountUser",              # Assign SAs to resources (actAs)
    "roles/monitoring.editor",                   # Uptime checks, alerts, dashboards
    "roles/logging.configWriter",                # Log metrics, sinks, buckets, exclusions
    "roles/binaryauthorization.policyEditor",    # Binary Auth policy
    "roles/binaryauthorization.attestorsEditor", # Binary Auth attestors
    "roles/containeranalysis.notes.editor",      # Container Analysis notes
  ])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# Only the signed deploy-infra main workflow can administer Terraform.
resource "google_service_account_iam_member" "terraform_workload_identity" {
  service_account_id = google_service_account.terraform.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${var.workload_identity_pool_name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-infra.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }
}


resource "google_service_account_iam_member" "threat_bot_deploy_workload_identity" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${var.workload_identity_pool_name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-threat-bot.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }
}
