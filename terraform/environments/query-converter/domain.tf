# Native Cloud Run mapping has no separately provisioned forwarding rule,
# load balancer, reserved IP or Armor policy. DNS is managed by the root's
# reviewed domain rollout using the generated resource_records output.
resource "google_cloud_run_domain_mapping" "collector" {
  count    = local.enabled ? 1 : 0
  project  = google_project.reporting.project_id
  name     = var.report_domain
  location = var.region
  metadata {
    namespace = google_project.reporting.project_id
  }
  spec {
    route_name       = google_cloud_run_v2_service.collector[0].name
    certificate_mode = "AUTOMATIC"
    force_override   = false
  }
}
