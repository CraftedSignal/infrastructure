# Detailed scanner findings are never sent to public GitHub logs or artifacts.
resource "google_storage_bucket" "runtime_security_reports" {
  project                     = var.project_id
  name                        = "craftedsignal-runtime-security-reports-671785339580"
  location                    = "EUROPE-WEST1"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  lifecycle_rule {
    condition { age = 30 }
    action { type = "Delete" }
  }

  lifecycle { prevent_destroy = true }
}

resource "google_storage_bucket_iam_member" "runtime_security_reports_writer" {
  bucket = google_storage_bucket.runtime_security_reports.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:sa-runtime-security@${var.project_id}.iam.gserviceaccount.com"
}

resource "google_storage_bucket_iam_member" "runtime_security_reports_terraform" {
  bucket = google_storage_bucket.runtime_security_reports.name
  role   = "roles/storage.admin"
  member = "serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"

  lifecycle { prevent_destroy = true }
}
