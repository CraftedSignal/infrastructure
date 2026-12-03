# Project-wide OS Login settings. Managing each key independently preserves
# metadata written by GKE and other Google-managed services.
resource "google_compute_project_metadata_item" "enable_os_login" {
  project = var.project_id
  key     = "enable-oslogin"
  value   = "TRUE"
}

resource "google_compute_project_metadata_item" "enable_os_login_2fa" {
  project = var.project_id
  key     = "enable-oslogin-2fa"
  value   = "TRUE"
}
