resource "google_service_account" "cloudsql_backup_checker" {
  project      = var.project_id
  account_id   = "sa-cloudsql-backup-checker"
  display_name = "Cloud SQL Backup Recency Checker"
  description  = "Read-only BackupRuns checker and Cloud Logging status publisher for scheduled freshness alerts."
}

resource "google_project_iam_custom_role" "cloudsql_backup_checker" {
  project     = var.project_id
  role_id     = "cloudsqlBackupChecker"
  title       = "Cloud SQL Backup Recency Checker"
  description = "Read Cloud SQL backup run metadata and publish check status logs only."
  permissions = [
    "cloudsql.backupRuns.list",
    "cloudsql.instances.get",
    "serviceusage.services.use",
    "logging.logEntries.create",
  ]
}

resource "google_project_iam_member" "cloudsql_backup_checker" {
  project = var.project_id
  role    = google_project_iam_custom_role.cloudsql_backup_checker.id
  member  = "serviceAccount:${google_service_account.cloudsql_backup_checker.email}"
}

resource "google_service_account_iam_member" "cloudsql_backup_checker_workload_identity" {
  service_account_id = google_service_account.cloudsql_backup_checker.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${var.workload_identity_pool_name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"
}

resource "google_service_account_iam_member" "cloudsql_backup_checker_public_workload_identity" {
  count              = var.public_identity_prepared ? 1 : 0
  service_account_id = google_service_account.cloudsql_backup_checker.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"
}
