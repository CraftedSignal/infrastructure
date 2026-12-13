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
output "report_bucket" {
  description = "Private raw report bucket; the collector can only create objects."
  value       = google_storage_bucket.reports.name
}
output "cloud_run_name" {
  description = "The direct public service; application host/origin/CSRF checks reject unintended routes."
  value       = local.enabled ? google_cloud_run_v2_service.collector[0].name : null
}
output "domain_mapping_records" {
  description = "Publish these records through the reviewed Terraform DNS rollout; do not proxy Cloud Run through Cloudflare."
  value       = local.enabled ? google_cloud_run_domain_mapping.collector[0].status[0].resource_records : []
}
output "cloud_run_uri" {
  description = "Platform URI remains enabled for native mapping, but its Host is rejected by the collector."
  value       = local.enabled ? google_cloud_run_v2_service.collector[0].uri : null
}
