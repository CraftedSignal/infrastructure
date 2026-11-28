output "service_url" {
  description = "HTTPS URL of the Cloud Run ingestor"
  value       = google_cloud_run_v2_service.ingest.uri
}

output "load_balancer_ip" {
  description = "Global IP address of the Cloud Armor fronted load balancer (empty if no domain)"
  value       = var.domain != "" ? google_compute_global_address.function[0].address : ""
}
