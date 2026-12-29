# Service Usage reads distinguish a disabled Run API from incomplete inventory.
resource "google_project_iam_custom_role" "inventory" {
  project = var.project_id
  role_id = "runtimeArtifactInventory"
  title   = "Runtime artifact inventory"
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
  project = var.project_id
  role    = google_project_iam_custom_role.inventory.name
  member  = "serviceAccount:${var.scanner_service_account_email}"
}

# These permissions obtain endpoint metadata and connect to the DNS endpoint.
# Kubernetes object access is separately limited by the RBAC submodule.
resource "google_project_iam_custom_role" "cluster" {
  count       = var.cluster == null ? 0 : 1
  project     = var.project_id
  role_id     = "runtimeClusterConnect"
  title       = "Runtime inventory cluster connection"
  permissions = ["container.clusters.get", "container.clusters.connect"]
}

resource "google_project_iam_member" "cluster" {
  count   = var.cluster == null ? 0 : 1
  project = var.project_id
  role    = google_project_iam_custom_role.cluster[0].name
  member  = "serviceAccount:${var.scanner_service_account_email}"

  condition {
    title       = "runtime-inventory-cluster"
    description = "Only the configured production cluster; both accepted project identifiers are explicit."
    expression  = "resource.type == 'container.googleapis.com/Cluster' && resource.name in ['projects/${var.project_id}/locations/${var.cluster.location}/clusters/${var.cluster.name}', 'projects/${var.cluster.project_number}/locations/${var.cluster.location}/clusters/${var.cluster.name}']"
  }
}
