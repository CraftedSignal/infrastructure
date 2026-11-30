# gcp-infrastructure/terraform/modules/networking/main.tf
resource "google_compute_network" "main" {
  name                    = "craftedsignal-${var.environment}"
  auto_create_subnetworks = false
  project                 = var.project_id
}

resource "google_compute_subnetwork" "gke" {
  name          = "gke-subnet-${var.environment}"
  ip_cidr_range = var.gke_subnet_cidr
  region        = var.region
  network       = google_compute_network.main.id
  project       = var.project_id

  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = var.pods_cidr
  }

  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = var.services_cidr
  }

  private_ip_google_access = true

  log_config {
    aggregation_interval = var.environment == "prod" ? "INTERVAL_10_MIN" : "INTERVAL_30_SEC"
    flow_sampling        = var.environment == "prod" ? 0.01 : 0.1
    metadata             = "CUSTOM_METADATA"
    metadata_fields = [
      "src_gke_details",
      "dest_google_service",
    ]
  }
}

# Static egress IP for Cloud NAT (share with customers for allowlisting)
resource "google_compute_address" "nat_egress" {
  name         = "nat-egress-${var.environment}"
  region       = var.region
  project      = var.project_id
  address_type = "EXTERNAL"
  network_tier = "PREMIUM"
}

# Cloud NAT for egress
resource "google_compute_router" "main" {
  name    = "router-${var.environment}"
  region  = var.region
  network = google_compute_network.main.id
  project = var.project_id
}

resource "google_compute_router_nat" "main" {
  name                               = "nat-${var.environment}"
  router                             = google_compute_router.main.name
  region                             = var.region
  project                            = var.project_id
  nat_ip_allocate_option             = "MANUAL_ONLY"
  nat_ips                            = [google_compute_address.nat_egress.self_link]
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"

  log_config {
    enable = true
    filter = "ERRORS_ONLY"
  }

  lifecycle {
    # Provider v7 models this as ForceNew with default PUBLIC, but existing
    # Cloud NAT resources do not have it in state. Preserve the NAT in place.
    ignore_changes = [type]
  }
}

# Private Service Connect for Cloud SQL
resource "google_compute_global_address" "private_ip_range" {
  name          = "private-ip-range-${var.environment}"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.main.id
  project       = var.project_id
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.main.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_ip_range.name]
}

# Firewall: Deny all ingress by default
resource "google_compute_firewall" "deny_all_ingress" {
  name     = "deny-all-ingress-${var.environment}"
  network  = google_compute_network.main.name
  project  = var.project_id
  priority = 65534

  deny {
    protocol = "all"
  }

  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
}

# Firewall: Allow internal communication
resource "google_compute_firewall" "allow_internal" {
  name     = "allow-internal-${var.environment}"
  network  = google_compute_network.main.name
  project  = var.project_id
  priority = 1000

  allow {
    protocol = "tcp"
  }
  allow {
    protocol = "udp"
  }
  allow {
    protocol = "icmp"
  }

  direction     = "INGRESS"
  source_ranges = [var.gke_subnet_cidr, var.pods_cidr, var.services_cidr]
}

# Firewall: Allow HTTPS (443) from the internet only
resource "google_compute_firewall" "allow_https" {
  name     = "allow-https-${var.environment}"
  network  = google_compute_network.main.name
  project  = var.project_id
  priority = 900

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
}

# Firewall: Allow health checks from GCP load balancers
resource "google_compute_firewall" "allow_health_checks" {
  name     = "allow-health-checks-${var.environment}"
  network  = google_compute_network.main.name
  project  = var.project_id
  priority = 1000

  allow {
    protocol = "tcp"
    ports    = ["8080", "9090", "7233"]
  }

  direction = "INGRESS"
  # GCP health check and load balancer ranges
  source_ranges = ["35.191.0.0/16", "130.211.0.0/22"]
}
