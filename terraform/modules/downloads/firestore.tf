# terraform/modules/downloads/firestore.tf
#
# The download gate's own Firestore Native database. It is a named database, so
# it lives beside feed-notifier's "(default)" database in the same project and
# the two runtimes can be kept apart by database.

resource "google_firestore_database" "downloads" {
  project     = var.project_id
  name        = "downloads"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"

  # Once created, the location can't change. Don't accidentally tear it
  # down: the download log is the record of who fetched which release.
  deletion_policy                   = "ABANDON"
  delete_protection_state           = "DELETE_PROTECTION_ENABLED"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_ENABLED"

  depends_on = [google_project_service.firestore]
}

# Sessions are removed by Firestore once expires_at has passed. The service
# also checks expires_at itself: TTL deletion can lag by a day or more.
resource "google_firestore_field" "sessions_expires_at" {
  project    = var.project_id
  database   = google_firestore_database.downloads.name
  collection = "sessions"
  field      = "expires_at"

  ttl_config {}
}

# Serves the daily-limit count: license_id == X AND started_at >= T.
resource "google_firestore_index" "downloads_by_license_started_at" {
  project    = var.project_id
  database   = google_firestore_database.downloads.name
  collection = "downloads"

  fields {
    field_path = "license_id"
    order      = "ASCENDING"
  }

  fields {
    field_path = "started_at"
    order      = "ASCENDING"
  }
}

# --- IAM: the runtime SA reads and writes this database only --------------

# The condition keeps the grant off every other database in the project,
# feed-notifier's "(default)" included.
resource "google_project_iam_member" "firestore_user" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.downloads.email}"

  condition {
    title       = "downloads-database-only"
    description = "Documents and queries in the download gate's own Firestore database only."
    expression  = "resource.name == \"projects/${var.project_id}/databases/${google_firestore_database.downloads.name}\""
  }
}
