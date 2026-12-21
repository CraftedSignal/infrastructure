mock_provider "google" {
  override_during = plan
}

mock_provider "random" {
  override_during = plan
}

mock_provider "kubernetes" {
  override_during = plan
}

mock_provider "helm" {
  override_during = plan
}

mock_provider "helm" {
  alias           = "application"
  override_during = plan
}

mock_provider "cloudflare" {
  override_during = plan
}

mock_provider "time" {
  override_during = plan
}

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"

  cloudflare_api_token = "test-token"
}

run "production_defaults_preserve_gke_identity_and_storage_safety" {
  command = plan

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
      budget_publisher_ready           = true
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

  override_module {
    target = module.platform
    outputs = {
      cluster_endpoint       = "127.0.0.1"
      cluster_ca_certificate = "dGVzdA=="
    }
  }

  plan_options {
    target = [kubernetes_manifest.confidential_compute_class]
  }

  assert {
    condition = (
      length(kubernetes_manifest.confidential_compute_class.manifest.spec.priorities) == 2 &&
      alltrue([
        for priority in kubernetes_manifest.confidential_compute_class.manifest.spec.priorities :
        try(priority.storage.bootDiskSize == 30 && priority.storage.bootDiskType == "pd-balanced", false)
      ])
    )
    error_message = "Both confidential ComputeClass priorities must use 30 GiB pd-balanced boot disks."
  }

  assert {
    condition = (
      local.production_gke_cluster_name == "craftedsignal-prod" &&
      local.critical_resource_deletion_protection
    )
    error_message = "Production must keep the existing GKE cluster identity and deletion protection enabled for GKE and Cloud SQL."
  }
}
