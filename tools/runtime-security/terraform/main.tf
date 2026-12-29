locals {
  repository_id         = "1155322151"
  rebuild_repository_id = "1477651392"
  owner_id              = "217312886"
  workflow_ref          = "CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main"
  projects              = toset([var.prod_project_id, var.shared_project_id])
  image_repositories = toset([
    "craftedsignal",
    "error-reporting",
  ])
}

resource "google_service_account" "scanner" {
  project      = var.shared_project_id
  account_id   = "sa-runtime-security"
  display_name = "Runtime artifact security inventory"
  description  = "Read-only deployed-image inventory and image download for the reviewed runtime-security workflow."
}

# Keep this trust boundary separate from the existing deployment federation pool.
resource "google_iam_workload_identity_pool" "scanner" {
  project                   = var.shared_project_id
  workload_identity_pool_id = "runtime-security"
  display_name              = "Runtime security workflow"
}

resource "google_iam_workload_identity_pool_provider" "scanner" {
  project                            = var.shared_project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.scanner.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-main"
  display_name                       = "Infrastructure main scanner"

  attribute_mapping = {
    "google.subject"                = "assertion.sub"
    "attribute.repository_id"       = "assertion.repository_id"
    "attribute.repository_owner_id" = "assertion.repository_owner_id"
    "attribute.ref"                 = "assertion.ref"
    "attribute.workflow_ref"        = "assertion.workflow_ref"
    "attribute.event_name"          = "assertion.event_name"
  }
  attribute_condition = join(" && ", [
    var.infrastructure_rebuild_cutover_enabled ? "((assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '${local.repository_id}') || (assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '${local.rebuild_repository_id}'))" : "(assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '${local.repository_id}')",
    "assertion.repository_owner_id == '${local.owner_id}'",
    "assertion.repository_visibility == 'private'",
    "assertion.ref == 'refs/heads/main'",
    "assertion.workflow_ref == '${local.workflow_ref}'",
    "assertion.event_name in ['schedule', 'workflow_dispatch']",
  ])

  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["${google_iam_workload_identity_pool.scanner.name}/providers/github-main"]
  }
}

resource "google_service_account_iam_member" "federation" {
  service_account_id = google_service_account.scanner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.scanner.name}/attribute.repository_id/${local.repository_id}"
}

resource "google_service_account_iam_member" "federation_rebuild" {
  count              = var.infrastructure_rebuild_cutover_enabled ? 1 : 0
  service_account_id = google_service_account.scanner.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.scanner.name}/attribute.repository_id/${local.rebuild_repository_id}"
}

# Service Usage reads distinguish a disabled Run API from incomplete inventory.
resource "google_project_iam_custom_role" "inventory" {
  for_each = local.projects
  project  = each.value
  role_id  = "runtimeArtifactInventory"
  title    = "Runtime artifact inventory"
  permissions = [
    "run.services.list",
    # Rollout settling re-reads the service returned by list; revisions use
    # their existing get permission. Neither operation changes the service.
    "run.services.get",
    "run.revisions.get",
    "run.jobs.list",
    "run.executions.list",
    "run.tasks.list",
    "serviceusage.services.get",
  ]
}

resource "google_project_iam_member" "inventory" {
  for_each = local.projects
  project  = each.value
  role     = google_project_iam_custom_role.inventory[each.key].name
  member   = "serviceAccount:${google_service_account.scanner.email}"
}

# These permissions obtain endpoint metadata and connect to the DNS endpoint.
# Kubernetes object access is separately limited by the RBAC submodule.
resource "google_project_iam_custom_role" "cluster" {
  project     = var.prod_project_id
  role_id     = "runtimeClusterConnect"
  title       = "Runtime inventory cluster connection"
  permissions = ["container.clusters.get", "container.clusters.connect"]
}

resource "google_project_iam_member" "cluster" {
  project = var.prod_project_id
  role    = google_project_iam_custom_role.cluster.name
  member  = "serviceAccount:${google_service_account.scanner.email}"

  condition {
    title       = "runtime-inventory-cluster"
    description = "Only the configured production cluster; both accepted project identifiers are explicit."
    expression  = "resource.type == 'container.googleapis.com/Cluster' && resource.name in ['projects/${var.prod_project_id}/locations/${var.region}/clusters/${var.cluster_name}', 'projects/${var.prod_project_number}/locations/${var.region}/clusters/${var.cluster_name}']"
  }
}

resource "google_artifact_registry_repository_iam_member" "images" {
  for_each   = local.image_repositories
  project    = var.shared_project_id
  location   = var.region
  repository = each.value
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.scanner.email}"
}
