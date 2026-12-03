mock_provider "google" {}
mock_provider "random" {}
mock_provider "kubernetes" {}
mock_provider "helm" {}
mock_provider "helm" {
  alias = "application"
}
mock_provider "cloudflare" {}
mock_provider "time" {}

override_module {
  target = module.networking
  outputs = {
    network_name        = "test-network"
    network_id          = "projects/craftedsignal-prod/global/networks/test"
    gke_subnet_name     = "test-subnet"
    gke_subnet_id       = "projects/craftedsignal-prod/regions/europe-west1/subnetworks/test"
    pods_ip_range_name  = "pods"
    services_range_name = "services"
  }
}

override_module {
  target = module.security
  outputs = {
    gke_node_service_account_email   = "gke-node@craftedsignal-prod.iam.gserviceaccount.com"
    app_service_account_email        = "app@craftedsignal-prod.iam.gserviceaccount.com"
    worker_service_account_email     = "worker@craftedsignal-prod.iam.gserviceaccount.com"
    temporal_service_account_email   = "temporal@craftedsignal-prod.iam.gserviceaccount.com"
    key_broker_service_account_email = "key-broker@craftedsignal-prod.iam.gserviceaccount.com"
    gke_secrets_kms_key_id           = "projects/craftedsignal-prod/locations/europe-west1/keyRings/test/cryptoKeys/gke"
    cloudsql_kms_key_id              = "projects/craftedsignal-prod/locations/europe-west1/keyRings/test/cryptoKeys/cloudsql"
    storage_kms_key_id               = "projects/craftedsignal-prod/locations/europe-west1/keyRings/test/cryptoKeys/storage"
    platform_kek_kms_key_id          = "projects/craftedsignal-prod/locations/europe-west1/keyRings/test/cryptoKeys/platform"
    attestor_kms_key_id              = "projects/craftedsignal-prod/locations/europe-west1/keyRings/test/cryptoKeys/attestor"
  }
}

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"

  cloudflare_api_token = "unused-test-token"
}

run "explicitly_allow_no_public_control_plane_clients" {
  command = plan
  variables {
    authorized_networks = []
  }
  plan_options {
    target = [module.platform.google_container_cluster.main]
  }
  assert {
    condition     = length(var.authorized_networks) == 0
    error_message = "Operator IP addresses must come from reviewed private inputs."
  }
}

run "reject_worldwide_control_plane_access" {
  command = plan
  variables {
    authorized_networks = [{ cidr = "0.0.0.0/0", name = "worldwide" }]
  }
  plan_options {
    target = [module.platform.google_container_cluster.main]
  }
  expect_failures = [var.authorized_networks]
}

run "reject_invalid_control_plane_cidrs" {
  command = plan
  variables {
    authorized_networks = [{ cidr = "operator.example.invalid", name = "invalid" }]
  }
  plan_options {
    target = [module.platform.google_container_cluster.main]
  }
  expect_failures = [var.authorized_networks]
}

run "allow_explicit_narrow_operator_network" {
  command = plan
  variables {
    authorized_networks = [{ cidr = "192.0.2.1/32", name = "operator" }]
  }
  plan_options {
    target = [module.platform.google_container_cluster.main]
  }
  assert {
    condition     = var.authorized_networks[0].cidr == "192.0.2.1/32"
    error_message = "Explicit operator IPs must remain available for controlled access migrations."
  }
}
