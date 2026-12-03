# Central case-management API for vendor-owned infrastructure incidents.
resource "google_project_service" "cloud_support" {
  project            = var.project_id
  service            = "cloudsupport.googleapis.com"
  disable_on_destroy = false
}
