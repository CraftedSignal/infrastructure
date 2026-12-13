output "frontend" {
  description = "Public build variables; empty until the reporting service is enabled. Rebuild Pages after changes."
  value = {
    REPORT_ENDPOINT = local.enabled ? "https://${var.report_domain}/v1/reports" : ""
    BOT_SITE_KEY    = local.enabled ? google_recaptcha_enterprise_key.reporting.name : ""
  }
}
output "image_repository" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${local.name}/collector"
}
output "report_log_view" {
  value = google_logging_log_view.reports.id
}
output "load_balancer_ip" {
  value = local.enabled ? google_compute_global_address.collector[0].address : null
}
output "cloud_run_name" {
  description = "For the deployment-time bypass/ingress checks; no public run.app URL is exposed."
  value       = local.enabled ? google_cloud_run_v2_service.collector[0].name : null
}
