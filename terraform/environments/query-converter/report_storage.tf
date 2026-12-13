# A Cloud Logging entry is limited to 256 KiB. Keep full consented reports in
# private objects and emit only a small metadata/pointer entry to the log sink.
resource "google_storage_bucket" "reports" {
  project                     = google_project.reporting.project_id
  name                        = "${var.project_id}-reports"
  location                    = upper(var.region)
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = false
  }
  # GCS otherwise defaults to seven extra days of soft-deleted retention.
  soft_delete_policy {
    retention_duration_seconds = 0
  }
  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age = 30
    }
  }
  depends_on = [google_project_service.reporting["storage.googleapis.com"]]
}

resource "google_storage_bucket_iam_member" "collector_reports" {
  bucket = google_storage_bucket.reports.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.collector.email}"
}

resource "google_storage_bucket_iam_member" "report_readers" {
  for_each = var.report_readers
  bucket   = google_storage_bucket.reports.name
  role     = "roles/storage.objectViewer"
  member   = each.value
}
