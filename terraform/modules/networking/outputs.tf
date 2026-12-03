# gcp-infrastructure/terraform/modules/networking/outputs.tf
output "network_name" {
  description = "VPC network name"
  value       = google_compute_network.main.name
}

output "network_id" {
  description = "VPC network ID"
  value       = google_compute_network.main.id
}

output "gke_subnet_name" {
  description = "GKE subnet name"
  value       = google_compute_subnetwork.gke.name
}

output "gke_subnet_id" {
  description = "GKE subnet ID"
  value       = google_compute_subnetwork.gke.id
}

output "private_vpc_connection" {
  description = "Private VPC connection for Cloud SQL"
  value       = google_service_networking_connection.private_vpc_connection.id
}

output "pods_ip_range_name" {
  description = "Name of the secondary IP range for GKE pods"
  value       = "pods"
}

output "services_ip_range_name" {
  description = "Name of the secondary IP range for GKE services"
  value       = "services"
}

output "nat_egress_ip" {
  description = "Static egress IP for Cloud NAT (share with customers for allowlisting)"
  value       = google_compute_address.nat_egress.address
}
