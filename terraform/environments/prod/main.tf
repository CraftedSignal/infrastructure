# gcp-infrastructure/terraform/environments/prod/main.tf
terraform {
  required_version = ">= 1.11.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.10"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 3.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 3.2"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.19"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.14.2"
    }
  }

  backend "gcs" {
    bucket = "craftedsignal-tfstate-prod-589210153874"
    prefix = "prod"
  }
}

provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id
}

provider "cloudflare" {
  # GitHub environment secrets are occasionally pasted with shell-style
  # wrapping quotes. Cloudflare tokens cannot contain quote characters, so
  # normalize only surrounding whitespace/quotes and preserve the token body.
  api_token = trim(var.cloudflare_api_token, " \t\r\n\"'")
}

provider "kubernetes" {
  host  = "https://${module.platform.cluster_dns_endpoint}"
  token = module.ephemeral_inputs.google_access_token
}

provider "helm" {
  kubernetes = {
    host  = "https://${module.platform.cluster_dns_endpoint}"
    token = module.ephemeral_inputs.google_access_token
  }
}

provider "helm" {
  # Only the application history migrated to ConfigMaps; Temporal retains its
  # existing Secret-backed history on the default provider.
  alias       = "application"
  helm_driver = "configmap"
  kubernetes = {
    host  = "https://${module.platform.cluster_dns_endpoint}"
    token = module.ephemeral_inputs.google_access_token
  }
}

locals {
  # Terraform and the release workflow consume the same committed image pin.
  platform_release_pin            = jsondecode(file("${path.module}/../../../k8s/charts/craftedsignal/release-prod.json"))
  environment                     = "prod"
  confidential_compute_class_name = "craftedsignal-confidential-sev"
  # Shared reliable pool; app, worker, TI-bot, Temporal and proxy may consolidate.
  confidential_ondemand_compute_class_name = "craftedsignal-confidential-sev-ondemand"
  production_gke_cluster_name              = "craftedsignal-prod"
  critical_resource_deletion_protection    = true
}

# Retained metadata anchor; there is no automated credential rotator, so no
# production module opts in to scheduled rotation events.
resource "time_static" "secret_rotation" {}

module "ephemeral_inputs" {
  source     = "../../modules/ephemeral_inputs"
  project_id = var.project_id
}

# Preserve the existing application password in state until the live credential
# and its recovery path have been verified. It previously populated DB_PASSWORD.
resource "random_password" "app_db" {
  length  = 32
  special = true

  lifecycle {
    prevent_destroy = true
  }
}

# Keep the password until the pinned Temporal chart and deployed release are
# verified to no longer consume temporal-db-credentials.
resource "random_password" "temporal_db" {
  length  = 32
  special = true
}

# Get project number
data "google_project" "current" {
  project_id = var.project_id
}

# Networking
module "networking" {
  source = "../../modules/networking"

  project_id  = var.project_id
  region      = var.region
  environment = local.environment
}

# Security
module "security" {
  source = "../../modules/security"

  project_id                       = var.project_id
  project_number                   = data.google_project.current.number
  region                           = var.region
  environment                      = local.environment
  workload_identity_pool_name      = var.workload_identity_pool_name
  public_identity_prepared         = var.public_identity_prepared
  github_repo                      = var.github_repo
  enable_downloads                 = var.enable_downloads
  terraform_feed_resources_enabled = true
  enable_access_approval           = true
  access_approval_approver_email   = var.human_operator_email
  # The separate organization billing-domain exception does not grant that
  # domain access to production IAM. Preserve production's narrower boundary.
  allowed_policy_member_domains         = var.allowed_policy_member_domains
  budget_publisher_drs                  = var.budget_publisher_drs
  allowed_resource_locations            = var.allowed_resource_locations
  enable_workload_identity_bindings     = var.enable_workload_identity_bindings
  binary_authorization_enforcement_mode = var.binary_authorization_enforcement_mode
  binary_authorization_approved_images  = local.approved_vendor_images
  terraform_secret_payload_secret_ids = [
    "error-reporting-slack-webhook-prod",
    "feed-notifier-dispatch-token-prod",
    "slack-webhook-token",
  ]
  application_encryption = merge(var.application_encryption, {
    grant_runtime_service_accounts = true
  })
}

# Pub/Sub topic for GKE upgrade notifications
resource "google_pubsub_topic" "gke_notifications" {
  name    = "gke-notifications-${local.environment}"
  project = var.project_id

  labels = {
    environment = local.environment
    purpose     = "gke-upgrade-notifications"
  }
}

# CraftedSignal GCP platform module
module "platform" {
  source = "git::https://github.com/CraftedSignal/terraform.git//gcp/modules/platform?ref=59cfb720f01ab75d5521b17f0481ecc8450f9658"

  project_id  = var.project_id
  region      = var.region
  environment = local.environment
  app_domain  = var.app_domain

  # Existing prod modules still own API service enablement. Avoid duplicate
  # google_project_service ownership while adopting GKE, Cloud SQL, and WAF.
  enable_project_services = false

  network = {
    create                        = false
    network_name                  = module.networking.network_name
    network_id                    = module.networking.network_id
    subnetwork_name               = module.networking.gke_subnet_name
    subnetwork_id                 = module.networking.gke_subnet_id
    pods_range_name               = module.networking.pods_ip_range_name
    services_range_name           = module.networking.services_ip_range_name
    master_cidr                   = "172.16.0.0/28"
    create_private_service_access = false
    enable_cloud_nat              = false
  }

  service_accounts = {
    create          = false
    manage_iam      = false
    gke_nodes_email = module.security.gke_node_service_account_email
    app_email       = module.security.app_service_account_email
    worker_email    = module.security.worker_service_account_email
    temporal_email  = module.security.temporal_service_account_email
  }

  kms = {
    create                   = false
    manage_iam               = false
    gke_key_id               = module.security.gke_secrets_kms_key_id
    cloudsql_key_id          = module.security.cloudsql_kms_key_id
    secrets_key_id           = module.security.storage_kms_key_id
    artifact_registry_key_id = module.security.storage_kms_key_id
    platform_kek_key_id      = module.security.platform_kek_kms_key_id
    attestor_key_id          = module.security.attestor_kms_key_id
    attestor_key_version     = 2
  }

  gke_rbac_security_group = var.gke_rbac_security_group

  gke = {
    cluster_name = local.production_gke_cluster_name
    # Classic HPA is enough at our load (CPU 1-6% of a 70% target); the
    # PERFORMANCE profile adds a GKE-managed exporter that logs ~270 ERRORs
    # a day when its upstream stream is recycled.
    hpa_profile                  = "NONE"
    release_channel              = "STABLE"
    deletion_protection          = local.critical_resource_deletion_protection
    private_endpoint             = false
    confidential_nodes           = var.enable_confidential_gke_nodes
    binary_authorization         = true
    managed_prometheus           = true
    notification_topic_id        = google_pubsub_topic.gke_notifications.id
    configure_node_config        = false
    dns_endpoint_external_access = true
    master_authorized_networks   = var.authorized_networks
    maintenance_start_time       = "2026-02-07T00:00:00Z"
    maintenance_end_time         = "2026-02-07T06:00:00Z"
    maintenance_recurrence       = "FREQ=WEEKLY;BYDAY=SA,SU"
  }

  # One vCPU: over the 40 days to 2027-01-02 no minute used more than 40% of
  # two, and the average was 8%. Keep at least 6 GiB: the default connection
  # limit follows the memory, 200 from 6 GiB but only 100 below.
  cloudsql = {
    instance_name             = "craftedsignal-prod"
    database_version          = "POSTGRES_15"
    ssl_mode                  = "ENCRYPTED_ONLY"
    tier                      = "db-custom-1-6144"
    availability_type         = "ZONAL"
    disk_size                 = 20
    disk_autoresize_limit     = 500
    deletion_protection       = local.critical_resource_deletion_protection
    retained_backups          = 30
    retain_backups_on_delete  = true
    backup_start_time         = "03:00"
    maintenance_day           = 7
    maintenance_hour          = 3
    enable_iam_authentication = true
    create_password_users     = false
    database_flags = {
      log_connections    = "on"
      log_disconnections = "on"
    }
  }

  artifact_registry = {
    create = false
  }

  secrets = {
    create = false
  }

  binary_authorization = {
    create_resources = false
    enforcement_mode = var.binary_authorization_enforcement_mode
  }

  application_encryption = merge(var.application_encryption, {
    create_key_broker_service_account   = false
    key_broker_service_account_email    = module.security.key_broker_service_account_email
    enable_key_broker_workload_identity = false
  })

  cloud_armor = {
    # The local shared_waf module adopts the existing policy and reCAPTCHA key.
    enabled                   = false
    policy_name               = "craftedsignal-waf-prod"
    recaptcha_enabled         = false
    recaptcha_enforcement     = false
    recaptcha_score_threshold = 0.3
    waf_preview               = true
    login_rate_limit_count    = 20
    login_rate_limit_window   = 60
    signup_rate_limit_count   = 5
    signup_rate_limit_window  = 60
    reset_rate_limit_count    = 5
    reset_rate_limit_window   = 60
    global_rate_limit_count   = 1000
    global_rate_limit_window  = 60
  }

  depends_on = [module.networking, module.security]
}

# One host-aware policy serves all four external backends. State moves in
# waf_migration.tf preserve the existing app policy and both reCAPTCHA keys.
module "shared_waf" {
  source = "../../modules/shared-waf"

  project_id         = var.project_id
  environment        = local.environment
  app_domain         = var.app_domain
  feed_domain        = var.feed_notifier_domain
  feed_site_origin   = var.feed_notifier_site_origin
  static_site_domain = "feed.craftedsignal.io"
  reporting_domain   = "reporting.craftedsignal.io"
  downloads_domain   = var.downloads_domain
  enable_downloads   = var.enable_downloads

  app_recaptcha_score_threshold     = 0.3
  feed_recaptcha_score_threshold    = 0.5
  app_waf_preview                   = false
  enable_endpoint_throttles         = var.waf_enable_endpoint_throttles
  app_recaptcha_enforcement_preview = false
  app_waf_enforced_priorities       = [3010]
  feed_waf_preview                  = false

  # Temporary: library, guide and hunt forms carry detection content in fields
  # outside the named list, and the blocking groups rejected those submissions.
  # Every parameter value is exempt until those fields are named; headers,
  # cookies and the path are still inspected.
  app_waf_exclude_all_parameter_values = true

  # Per client IP per 60s at the edge. One office NAT can put dozens of people
  # behind a single address, and the pentest (F4) showed 30 page loads/min
  # across every GET /auth/* locked sign-in, signup and reset for all of them.
  # The edge only absorbs floods; the app limits each auth endpoint separately
  # (pkg/ratelimit/endpoint.go) and throttles failed logins per (email, IP).
  app_login_rate_limit_count      = 120
  app_auth_page_rate_limit_count  = 300
  app_signup_rate_limit_count     = 30
  app_reset_rate_limit_count      = 30
  app_global_rate_limit_count     = 1000
  feed_subscribe_rate_limit_count = 10
  reporting_rate_limit_count      = 60

  # License holders sign in a few times a day; the service limits attempts too.
  downloads_login_rate_limit_count = 10
}

# The app uses IAM database authentication without a database password.
# Temporal's IAM SQL proxy is configured, but the pinned chart still reads its
# SQL password from temporal-db-credentials; retain it pending live verification.
# Legacy Postgres role cleanup requires a separate verified migration.

# Allow the app/worker SAs to mint IAM DB tokens and open Cloud SQL
# connections. roles/cloudsql.instanceUser covers the login itself;
# roles/cloudsql.client is needed for the Cloud SQL Admin API path that the
# Go pgx IAM auth helper uses to fetch ephemeral credentials.
resource "google_project_iam_member" "app_cloudsql_instance_user" {
  project = var.project_id
  role    = "roles/cloudsql.instanceUser"
  member  = "serviceAccount:${module.security.app_service_account_email}"
}

resource "google_project_iam_member" "app_cloudsql_client" {
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = "serviceAccount:${module.security.app_service_account_email}"
}

resource "google_project_iam_member" "worker_cloudsql_instance_user" {
  project = var.project_id
  role    = "roles/cloudsql.instanceUser"
  member  = "serviceAccount:${module.security.worker_service_account_email}"
}

resource "google_project_iam_member" "worker_cloudsql_client" {
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = "serviceAccount:${module.security.worker_service_account_email}"
}

# Temporal connects through a Cloud SQL Auth Proxy sidecar (deployed in
# temporal-system); the proxy mints tokens via Workload Identity, so the
# Temporal SA needs the same instanceUser + client roles as the app.
resource "google_project_iam_member" "temporal_cloudsql_instance_user" {
  project = var.project_id
  role    = "roles/cloudsql.instanceUser"
  member  = "serviceAccount:${module.security.temporal_service_account_email}"
}

resource "google_project_iam_member" "temporal_cloudsql_client" {
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = "serviceAccount:${module.security.temporal_service_account_email}"
}

# Monitoring - Higher connection threshold for production
module "monitoring" {
  source = "../../modules/monitoring"

  project_id                         = var.project_id
  region                             = var.region
  environment                        = local.environment
  app_domain                         = var.app_domain
  feed_notifier_service_name         = module.feed_notifier.service_name
  threat_feed_bundle_bucket          = module.threat_feed_storage.bundle_bucket_name
  feed_notifier_domain               = var.feed_notifier_domain
  slack_channel                      = var.slack_channel
  slack_token                        = module.ephemeral_inputs.slack_webhook_token
  slack_token_revision               = var.slack_webhook_token_revision
  storage_kms_key_id                 = module.security.storage_kms_key_id
  cloudsql_max_connections           = 200
  billing_account_id                 = var.billing_account_id
  gke_notification_topic_name        = google_pubsub_topic.gke_notifications.name
  gke_notification_subscription_name = "gke-notifications-prod-ops"
  gke_notification_operator_member   = "user:${var.human_operator_email}"
  secret_rotation_subscription_name  = "secret-rotation-ops-prod"
  enable_vpc_sc_dry_run_monitoring   = true
  enable_vpc_sc_dry_run_alerting     = false
}

# Public threat-feed alert subscriptions (Slack/Teams webhook + email).
# Cloud Run service: Hugo subscribe form posts here, threat-feed Site
# Deploy workflow POSTs new-brief events to /dispatch.
module "feed_notifier" {
  source = "../../modules/feed-notifier"

  site_backend_service_id   = var.feed_reader_activate_web ? module.feed_reader.backend_service_id : module.feed_site.backend_service_id
  reader_backend_service_id = module.feed_reader.backend_service_id
  reader_api_enabled        = var.feed_reader_activate_api && var.feed_reader_image != ""
  certificate_map           = var.feed_site_activate_tls ? module.feed_site.certificate_map : ""

  project_id  = var.project_id
  region      = var.region
  environment = local.environment

  # Source: CraftedSignal/ti-bot@3883da1d07a629fdb2a726aa7d092e1064cbe6c0 (Go 1.27.5).
  image             = "${var.region}-docker.pkg.dev/${var.shared_project_id}/craftedsignal/feed-notifier@sha256:524a74cac43f6ee90eefd2afa0a7ee25aa14201b35a504f48402f7b625782093"
  create_firestore  = var.feed_notifier_create_firestore
  smtp_from         = "CraftedSignal Threat Feed <noreply@craftedsignal.io>"
  site_origin       = var.feed_notifier_site_origin
  public_invocation = var.feed_notifier_public_invocation
  domain            = var.feed_notifier_domain
  service_url       = var.feed_notifier_service_url

  # Send via the Gmail API (keyless DWD) as the noreply@ alias; the DWD
  # subject is the real Workspace user. Runtime SA client ID must be authorized
  # for the gmail.send scope in Google Admin (domain-wide delegation).
  gmail_subject = var.gmail_delegated_subject

  # Scale to zero: cold starts on the subscribe form are acceptable and
  # keeping a warm 1 vCPU instance costs ~$60/mo. The module default is 0.
  min_instances = 0

  shared_security_policy_id   = module.shared_waf.security_policy_id
  external_recaptcha_site_key = module.shared_waf.feed_recaptcha_site_key
  ssl_policy_id               = google_compute_ssl_policy.production_modern.id
}

# --- Kubernetes Namespaces ---

resource "kubernetes_namespace_v1" "craftedsignal" {
  metadata {
    name = "craftedsignal"
    labels = {
      environment                                  = local.environment
      managed-by                                   = "terraform"
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "pod-security.kubernetes.io/audit"           = "restricted"
      "pod-security.kubernetes.io/audit-version"   = "latest"
      "pod-security.kubernetes.io/warn"            = "restricted"
      "pod-security.kubernetes.io/warn-version"    = "latest"
    }
  }

  lifecycle {
    ignore_changes = [
      metadata[0].annotations,
    ]
  }

  depends_on = [module.platform]
}

resource "kubernetes_namespace_v1" "temporal" {
  metadata {
    name = "temporal-system"
    labels = {
      environment                                  = local.environment
      managed-by                                   = "terraform"
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "pod-security.kubernetes.io/audit"           = "restricted"
      "pod-security.kubernetes.io/audit-version"   = "latest"
      "pod-security.kubernetes.io/warn"            = "restricted"
      "pod-security.kubernetes.io/warn-version"    = "latest"
    }
  }

  lifecycle {
    ignore_changes = [
      metadata[0].annotations,
    ]
  }

  depends_on = [module.platform]
}

resource "kubernetes_manifest" "confidential_compute_class" {
  manifest = {
    apiVersion = "cloud.google.com/v1"
    kind       = "ComputeClass"
    metadata = {
      name = local.confidential_compute_class_name
      labels = {
        environment = local.environment
        managed-by  = "terraform"
      }
    }
    spec = {
      description = "AMD SEV Confidential GKE Nodes for CraftedSignal production workloads."
      autopilot = {
        enabled = true
      }
      nodePoolAutoCreation = {
        enabled = true
      }
      nodePoolConfig = {
        confidentialNodeType = "SEV"
      }
      activeMigration = {
        optimizeRulePriority = true
      }
      priorities = [
        {
          machineFamily = "n2d"
          spot          = true
          storage = {
            bootDiskSize = 30
            bootDiskType = "pd-balanced"
          }
        },
        {
          machineFamily = "n2d"
          storage = {
            bootDiskSize = 30
            bootDiskType = "pd-balanced"
          }
        }
      ]
      whenUnsatisfiable = "DoNotScaleUp"
    }
  }

  depends_on = [module.platform]
}

resource "kubernetes_manifest" "confidential_ondemand_compute_class" {
  manifest = {
    apiVersion = "cloud.google.com/v1"
    kind       = "ComputeClass"
    metadata = {
      name = local.confidential_ondemand_compute_class_name
      labels = {
        environment = local.environment
        managed-by  = "terraform"
      }
    }
    spec = {
      description = "AMD SEV Confidential GKE Nodes (non-Spot) for Temporal and its Cloud SQL proxy."
      autopilot = {
        enabled = true
      }
      nodePoolAutoCreation = {
        enabled = true
      }
      nodePoolConfig = {
        confidentialNodeType = "SEV"
      }
      priorities = [
        {
          machineFamily = "n2d"
          spot          = false
          storage = {
            bootDiskSize = 30
            bootDiskType = "pd-balanced"
          }
        }
      ]
      whenUnsatisfiable = "DoNotScaleUp"
    }
  }

  depends_on = [module.platform]
}

# --- Temporal DB Credentials Secret ---

resource "kubernetes_secret_v1" "temporal_db_credentials" {
  metadata {
    name      = "temporal-db-credentials"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  data = {
    password = random_password.temporal_db.result
    host     = module.platform.cloudsql_private_ip_address
  }
}

# --- BackendConfig (Cloud Armor + Health Check, no IAP in production) ---

resource "kubernetes_manifest" "app_backend_config" {
  # A manual `kubectl patch` (2026-04-24) also manages the CDN fields; take
  # ownership so Terraform stays the source of truth for this config.
  field_manager {
    force_conflicts = true
  }

  manifest = {
    apiVersion = "cloud.google.com/v1"
    kind       = "BackendConfig"
    metadata = {
      name      = "craftedsignal-backend"
      namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
    }
    spec = {
      securityPolicy = {
        name = module.shared_waf.security_policy_name
      }
      # Keep serving in-flight/keep-alive connections on a pod that GKE has
      # detached from the NEG. Must be <= the app's preStop sleep (10s, see
      # k8s/charts/craftedsignal/values-prod.yaml) so the pod is still alive
      # for the whole drain window.
      connectionDraining = {
        drainingTimeoutSec = 10
      }
      healthCheck = {
        checkIntervalSec = 15
        timeoutSec       = 5
        port             = 8080
        type             = "HTTP"
        requestPath      = "/health/live"
      }
      # Cloud CDN in front of the LB. Caching strategy is driven by the app:
      # - /assets/* sends `Cache-Control: public, max-age=3600, must-revalidate`
      #   (StaticAssetCache middleware). Pages link them with `?v=<build>`, so
      #   `v` is part of the cache key: after a deploy the new URLs miss and
      #   the CDN fetches the new files instead of serving the previous
      #   build's for up to an hour. Other query parameters stay out of it.
      # - every other route sends `Cache-Control: no-store`
      #   (SecurityHeaders middleware), which Cloud CDN respects under
      #   USE_ORIGIN_HEADERS and therefore never caches user/session data.
      # Set-Cookie and Authorization also make responses uncacheable by default.
      cdn = {
        enabled = true
        cachePolicy = {
          includeHost          = true
          includeProtocol      = true
          includeQueryString   = true
          queryStringWhitelist = ["v"]
        }
        cacheMode         = "USE_ORIGIN_HEADERS"
        requestCoalescing = true
        negativeCaching   = true
        negativeCachingPolicy = [
          { code = 404, ttl = 60 },
          { code = 410, ttl = 60 },
        ]
      }
    }
  }
}

resource "kubernetes_manifest" "app_managed_cert" {
  manifest = {
    apiVersion = "networking.gke.io/v1"
    kind       = "ManagedCertificate"
    metadata = {
      name      = "craftedsignal-cert"
      namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
    }
    spec = {
      domains = [var.app_domain]
    }
  }
}

resource "google_compute_ssl_policy" "production_modern" {
  project         = var.project_id
  name            = "craftedsignal-modern"
  description     = "Production policy: TLS 1.2 or newer"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}

resource "kubernetes_manifest" "app_frontend_config" {
  manifest = {
    apiVersion = "networking.gke.io/v1beta1"
    kind       = "FrontendConfig"
    metadata = {
      name      = "craftedsignal-frontend"
      namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
    }
    spec = {
      sslPolicy = google_compute_ssl_policy.production_modern.name
      redirectToHttps = {
        enabled          = true
        responseCodeName = "MOVED_PERMANENTLY_DEFAULT"
      }
    }
  }
}

resource "google_compute_global_address" "app" {
  name    = "craftedsignal-${local.environment}"
  project = var.project_id
}

resource "kubernetes_ingress_v1" "app" {
  metadata {
    name      = "craftedsignal"
    namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
    annotations = {
      "kubernetes.io/ingress.class"                 = "gce"
      "networking.gke.io/managed-certificates"      = "craftedsignal-cert"
      "networking.gke.io/v1beta1.FrontendConfig"    = "craftedsignal-frontend"
      "kubernetes.io/ingress.global-static-ip-name" = google_compute_global_address.app.name
    }
  }

  spec {
    default_backend {
      service {
        name = "craftedsignal"
        port {
          number = 80
        }
      }
    }
  }

  depends_on = [helm_release.craftedsignal]
}

# --- App Configuration ---

# App configuration in Secret
resource "kubernetes_secret_v1" "app_config" {
  metadata {
    name      = "craftedsignal-config"
    namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
  }

  data = {
    "config.yml" = yamlencode({
      log = {
        level  = "INFO"
        format = "json"
      }
      http = {
        port       = 8080
        interface  = "0.0.0.0"
        public_url = "https://${var.app_domain}"
      }
      security = {
        key_wrap_provider = "gcpkms"
        gcp_kms_key_name  = module.security.platform_kek_kms_key_id
        trusted_proxies = [
          "130.211.0.0/22", # GCP Load Balancer
          "35.191.0.0/16",  # GCP Health Checks
          # The load balancer appends its forwarding-rule address to
          # X-Forwarded-For after the client's; the app takes the rightmost
          # untrusted entry as the client.
          google_compute_global_address.app.address,
        ]
      }
      storage = {
        driver = "postgres"
        properties = {
          iam_auth                 = "true"
          instance_connection_name = module.platform.cloudsql_instance_connection_name
          user                     = "craftedsignal-app@craftedsignal-prod.iam"
          dbname                   = "craftedsignal"
          application_name         = "craftedsignal-app"
          # Raise the per-process pool from the previous 1/0 settings. With
          # maxReplicas=4 app + maxReplicas=3 worker pods the theoretical peak
          # is 7*15=105 connections. Temporal holds about 25 more. The
          # db-custom-1-6144 default is 200.
          # Idle equals open so the pool stays full after warm-up: a Cloud SQL
          # IAM login takes 0.6-1 s and runs inside whichever query needs the
          # connection, which is what most slow-query warnings were.
          max_open_conns = "15"
          max_idle_conns = "15"
        }
      }
      temporal = {
        address    = "temporal-frontend.temporal-system:7233"
        namespace  = "default"
        task_queue = "craftedsignal"
      }
      auth = {
        disable_registration = false
      }
      ai = {
        enabled         = true
        provider        = "vertexai"
        url             = "https://aiplatform.eu.rep.googleapis.com/v1/projects/${var.project_id}/locations/eu/endpoints/openapi"
        model           = "google/gemini-3.1-flash-lite"
        test_gen_model  = "google/gemini-3.1-flash-lite"
        max_tokens      = 8192
        timeout_seconds = 300
        max_concurrent  = 5
      }
      webauthn = {
        rp_id           = var.app_domain
        rp_display_name = "CraftedSignal"
        rp_origin       = "https://${var.app_domain}"
      }
      email = {
        provider      = "gmail"
        from          = "noreply@craftedsignal.io"
        gmail_subject = var.gmail_delegated_subject
      }
      recaptcha = {
        site_key = module.shared_waf.app_recaptcha_site_key
      }
    })
  }

  depends_on = [kubernetes_manifest.app_frontend_config]
}

# Worker configuration is identical to the server configuration except for its
# Cloud SQL identity and database attribution name. Build it structurally so a
# future occurrence of either string cannot be replaced accidentally.
resource "kubernetes_secret_v1" "worker_config" {
  metadata {
    name      = "craftedsignal-worker-config"
    namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
  }

  data = {
    "config.yml" = yamlencode(merge(
      yamldecode(kubernetes_secret_v1.app_config.data["config.yml"]),
      {
        storage = merge(
          yamldecode(kubernetes_secret_v1.app_config.data["config.yml"]).storage,
          {
            properties = merge(
              yamldecode(kubernetes_secret_v1.app_config.data["config.yml"]).storage.properties,
              {
                user             = "craftedsignal-worker@craftedsignal-prod.iam"
                application_name = "craftedsignal-worker"
              },
            )
          },
        )
      },
    ))
  }
}

# --- Helm Releases ---

resource "helm_release" "craftedsignal" {
  provider  = helm.application
  name      = "craftedsignal"
  namespace = kubernetes_namespace_v1.craftedsignal.metadata[0].name
  chart     = "${path.module}/../../../k8s/charts/craftedsignal"
  wait      = false
  # Helm waits for pre-install/pre-upgrade hooks (the migrate Job) within this
  # timeout even when wait = false. Keep it above the Job's
  # activeDeadlineSeconds (1800) so a long migration is not cut off by Helm.
  timeout = 1900
  values = [
    file("${path.module}/../../../k8s/charts/craftedsignal/values.yaml"),
    file("${path.module}/../../../k8s/charts/craftedsignal/values-prod.yaml"),
    jsonencode({
      image = {
        repository = split("@", local.platform_release_pin.image)[0]
        digest     = split("@", local.platform_release_pin.image)[1]
      }
    }),
  ]

  lifecycle {
    precondition {
      condition = (
        local.platform_release_pin.schema_version == 1 &&
        local.platform_release_pin.source_repository == "CraftedSignal/platform" &&
        can(regex("^[0-9a-f]{40}$", local.platform_release_pin.source_sha)) &&
        can(regex("^europe-west1-docker[.]pkg[.]dev/craftedsignal-shared/craftedsignal/app@sha256:[0-9a-f]{64}$", local.platform_release_pin.image))
      )
      error_message = "Production requires a committed platform release pin with an immutable digest and source SHA."
    }
  }

  set = [
    {
      name  = "serviceAccount.annotations.iam\\.gke\\.io/gcp-service-account"
      value = module.security.app_service_account_email
    },
    {
      name  = "envFrom.secrets[0]"
      value = "craftedsignal-license"
    },
    {
      name  = "envFrom.secrets[1]"
      value = "craftedsignal-credentials"
    },
    {
      name  = "extraVolumes[0].name"
      value = "config"
    },
    {
      name  = "extraVolumes[0].secret.secretName"
      value = kubernetes_secret_v1.app_config.metadata[0].name
    },
    {
      name  = "extraVolumeMounts[0].name"
      value = "config"
    },
    {
      name  = "extraVolumeMounts[0].mountPath"
      value = "/app/config.yml"
    },
    {
      name  = "extraVolumeMounts[0].subPath"
      value = "config.yml"
    },
    {
      name  = "extraVolumeMounts[0].readOnly"
      value = "true"
    },
  ]

  depends_on = [module.platform, kubernetes_manifest.confidential_ondemand_compute_class, kubernetes_secret_v1.app_config, kubernetes_secret_v1.worker_config]
}

# --- Temporal Network Policies ---

resource "kubernetes_network_policy_v1" "temporal_default_deny" {
  metadata {
    name      = "default-deny-all"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

resource "kubernetes_network_policy_v1" "temporal_allow_dns" {
  metadata {
    name      = "allow-dns"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Egress"]
    egress {
      # Observed NodeLocal resolver; kube-dns remains a label-scoped fallback.
      to {
        ip_block {
          cidr = "169.254.20.10/32"
        }
      }
      # NodeLocal also binds the observed kube-dns Service IP. Explicitly
      # permit it regardless of whether enforcement runs before or after DNAT.
      to {
        ip_block {
          cidr = "10.8.0.10/32"
        }
      }
      to {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "kube-system" }
        }
        pod_selector {
          match_labels = { "k8s-app" = "kube-dns" }
        }
      }
      ports {
        protocol = "UDP"
        port     = "53"
      }
      ports {
        protocol = "TCP"
        port     = "53"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "temporal_allow_internal" {
  metadata {
    name      = "allow-temporal-internal"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"     = "temporal"
        "app.kubernetes.io/instance" = "temporal"
      }
      match_expressions {
        key      = "app.kubernetes.io/component"
        operator = "In"
        values   = ["frontend", "history", "matching", "worker"]
      }
    }
    policy_types = ["Ingress", "Egress"]
    # Membership exists on every server. RPC ingress is scoped separately to
    # components that declare it, avoiding unresolved named ports on workers.
    # Cilium skips egress names shared by different component port numbers, so
    # keep exact numeric destinations. No HTTP, metrics or SQL ports are opened.
    ingress {
      from {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"     = "temporal"
            "app.kubernetes.io/instance" = "temporal"
          }
          match_expressions {
            key      = "app.kubernetes.io/component"
            operator = "In"
            values   = ["frontend", "history", "matching", "worker"]
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "membership"
      }
    }
    egress {
      to {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"      = "temporal"
            "app.kubernetes.io/instance"  = "temporal"
            "app.kubernetes.io/component" = "frontend"
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "7233"
      }
      ports {
        protocol = "TCP"
        port     = "6933"
      }
    }
    egress {
      to {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"      = "temporal"
            "app.kubernetes.io/instance"  = "temporal"
            "app.kubernetes.io/component" = "history"
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "7234"
      }
      ports {
        protocol = "TCP"
        port     = "6934"
      }
    }
    egress {
      to {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"      = "temporal"
            "app.kubernetes.io/instance"  = "temporal"
            "app.kubernetes.io/component" = "matching"
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "7235"
      }
      ports {
        protocol = "TCP"
        port     = "6935"
      }
    }
    egress {
      to {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"      = "temporal"
            "app.kubernetes.io/instance"  = "temporal"
            "app.kubernetes.io/component" = "worker"
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "6939"
      }
    }
  }

  # Install the replacement RPC grant before removing it from this policy.
  depends_on = [kubernetes_network_policy_v1.temporal_allow_rpc]
}

resource "kubernetes_network_policy_v1" "temporal_allow_rpc" {
  metadata {
    name      = "allow-temporal-rpc"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"     = "temporal"
        "app.kubernetes.io/instance" = "temporal"
      }
      match_expressions {
        key      = "app.kubernetes.io/component"
        operator = "In"
        values   = ["frontend", "history", "matching"]
      }
    }
    policy_types = ["Ingress"]
    ingress {
      from {
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"     = "temporal"
            "app.kubernetes.io/instance" = "temporal"
          }
          match_expressions {
            key      = "app.kubernetes.io/component"
            operator = "In"
            values   = ["frontend", "history", "matching", "worker"]
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "rpc"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "temporal_allow_frontend_from_app" {
  metadata {
    name      = "allow-frontend-from-app"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "temporal"
        "app.kubernetes.io/instance"  = "temporal"
        "app.kubernetes.io/component" = "frontend"
      }
    }
    policy_types = ["Ingress"]
    ingress {
      from {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "craftedsignal" }
        }
        pod_selector {
          match_labels = {
            "app.kubernetes.io/name"     = "craftedsignal"
            "app.kubernetes.io/instance" = "craftedsignal"
          }
          match_expressions {
            key      = "app.kubernetes.io/component"
            operator = "In"
            values   = ["server", "worker"]
          }
        }
      }
      ports {
        protocol = "TCP"
        port     = "7233"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "temporal_allow_cloudsql" {
  metadata {
    name      = "allow-cloudsql-egress"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"     = "temporal"
        "app.kubernetes.io/instance" = "temporal"
      }
      match_expressions {
        key      = "app.kubernetes.io/component"
        operator = "In"
        values   = ["frontend", "history", "matching", "worker"]
      }
    }
    policy_types = ["Egress"]
    # Server persistence is through the in-cluster IAM-authenticated proxy.
    egress {
      to {
        pod_selector {
          match_labels = { "app.kubernetes.io/name" = "cloudsql-proxy" }
        }
      }
      ports {
        protocol = "TCP"
        port     = "5432"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "temporal_allow_schema_proxy" {
  metadata {
    name      = "allow-schema-proxy"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = { "app.kubernetes.io/name" = "temporal-schema-update" }
    }
    policy_types = ["Egress"]
    egress {
      to {
        pod_selector {
          match_labels = { "app.kubernetes.io/name" = "cloudsql-proxy" }
        }
      }
      ports {
        protocol = "TCP"
        port     = "5432"
      }
    }
  }
}

resource "kubernetes_network_policy_v1" "temporal_allow_monitoring" {
  metadata {
    name      = "allow-monitoring"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"     = "temporal"
        "app.kubernetes.io/instance" = "temporal"
      }
      match_expressions {
        key      = "app.kubernetes.io/component"
        operator = "In"
        values   = ["frontend", "history", "matching", "worker"]
      }
    }
    policy_types = ["Ingress"]
    ingress {
      from {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "gke-gmp-system" }
        }
        pod_selector {
          match_labels = { "app.kubernetes.io/name" = "collector" }
        }
      }
      ports {
        protocol = "TCP"
        port     = "9090"
      }
    }
  }
}

# Temporal ServiceAccount — managed by Terraform (not Helm) to set automountServiceAccountToken: false
resource "kubernetes_service_account_v1" "temporal" {
  metadata {
    name      = "temporal"
    namespace = kubernetes_namespace_v1.temporal.metadata[0].name
  }

  automount_service_account_token = false

  depends_on = [module.platform]
}

resource "helm_release" "temporal" {
  name       = "temporal"
  namespace  = kubernetes_namespace_v1.temporal.metadata[0].name
  repository = "https://go.temporal.io/helm-charts"
  chart      = "temporal"
  # Pinned to the exact chart version deployed in prod. The helm provider stores
  # the resolved version in state and errors when the configured range does not
  # match the stored value, so an exact pin keeps plan/apply idempotent.
  # The server image is pinned separately in values-base.yaml
  # to match reviewed schema requirements, so chart movement cannot change
  # the server binary. The 1.31.5 -> 1.32.2 server upgrade needs no SQL changes.
  version = "1.5.0"
  wait    = false
  timeout = 120
  values = [
    file("${path.module}/../../../k8s/temporal/values-base.yaml"),
    file("${path.module}/../../../k8s/temporal/values-prod.yaml"),
  ]
  # The upstream chart hardcodes repository:tag. Preserve the reviewed digest,
  # but emit the canonical digest-only reference required by GKE admission.
  postrender = {
    binary_path = "${path.module}/../../../scripts/temporal-image-post-renderer.py"
    args = [
      "--expected-sha256",
      filesha256("${path.module}/../../../scripts/temporal-image-post-renderer.py"),
    ]
  }

  depends_on = [module.platform, kubernetes_manifest.confidential_compute_class, kubernetes_manifest.confidential_ondemand_compute_class, kubernetes_secret_v1.temporal_db_credentials]

}

# --- Cloudflare DNS ---

resource "cloudflare_dns_record" "app" {
  zone_id                 = var.cloudflare_zone_id
  name                    = var.app_domain
  content                 = google_compute_global_address.app.address
  type                    = "A"
  proxied                 = false
  ttl                     = 300
  include_shadow_metadata = false
}

# --- Cloudflare Zone Settings ---

resource "cloudflare_zone_setting" "always_use_https" {
  zone_id    = var.cloudflare_zone_id
  setting_id = "always_use_https"
  value      = "on"
}

resource "cloudflare_zone_setting" "min_tls_version" {
  zone_id    = var.cloudflare_zone_id
  setting_id = "min_tls_version"
  value      = "1.2"
}

resource "cloudflare_zone_setting" "http2" {
  zone_id    = var.cloudflare_zone_id
  setting_id = "http2"
  value      = "on"
}

resource "cloudflare_zone_setting" "http3" {
  zone_id    = var.cloudflare_zone_id
  setting_id = "http3"
  value      = "on"
}

resource "cloudflare_zone_setting" "security_header" {
  zone_id    = var.cloudflare_zone_id
  setting_id = "security_header"
  value = {
    strict_transport_security = {
      enabled            = true
      max_age            = 31536000
      include_subdomains = true
      preload            = true
      nosniff            = true
    }
  }
}

# --- Cloudflare Security Response Headers ---

resource "cloudflare_ruleset" "security_headers" {
  zone_id = var.cloudflare_zone_id
  name    = "Security response headers"
  kind    = "zone"
  phase   = "http_response_headers_transform"

  # v5: rules is a list attribute and action_parameters.headers is a map keyed
  # by header name (the v4 alphabetical-ordering workaround is no longer needed).
  # CSP allows reCAPTCHA Enterprise origins (script/connect/frame) and the
  # threat-feed notifier (connect) so feed.craftedsignal.io's subscribe form
  # works. Other subdomains don't load these resources, so the wider allowlist
  # is unused there but enables nothing new.
  rules = [{
    action = "rewrite"
    action_parameters = {
      headers = {
        "Content-Security-Policy" = {
          operation = "set"
          value     = "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://www.google.com https://www.gstatic.com https://www.recaptcha.net; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://notify.craftedsignal.io https://www.google.com https://www.recaptcha.net; frame-src https://www.google.com https://www.recaptcha.net; frame-ancestors 'self'"
        }
        "Permissions-Policy" = {
          operation = "set"
          value     = "geolocation=(), camera=(), microphone=(), payment=(), usb=(), interest-cohort=()"
        }
        "Referrer-Policy" = {
          operation = "set"
          value     = "strict-origin-when-cross-origin"
        }
        "X-Content-Type-Options" = {
          operation = "set"
          value     = "nosniff"
        }
        "X-Frame-Options" = {
          operation = "set"
          value     = "SAMEORIGIN"
        }
      }
    }
    expression  = "true"
    description = "Add security headers to all responses"
    enabled     = true
  }]
}


# --- kubernetes provider v3: migrate deprecated types to _v1 ---
# import/removed adopt the existing objects into the _v1 addresses without
# recreating them. Transient; can be deleted after the first successful apply.
import {
  to = kubernetes_namespace_v1.craftedsignal
  id = "craftedsignal"
}
removed {
  from = kubernetes_namespace.craftedsignal
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_namespace_v1.temporal
  id = "temporal-system"
}
removed {
  from = kubernetes_namespace.temporal
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_network_policy_v1.temporal_allow_cloudsql
  id = "temporal-system/allow-cloudsql-egress"
}
removed {
  from = kubernetes_network_policy.temporal_allow_cloudsql
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_network_policy_v1.temporal_allow_dns
  id = "temporal-system/allow-dns"
}
removed {
  from = kubernetes_network_policy.temporal_allow_dns
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_network_policy_v1.temporal_allow_frontend_from_app
  id = "temporal-system/allow-frontend-from-app"
}
removed {
  from = kubernetes_network_policy.temporal_allow_frontend_from_app
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_network_policy_v1.temporal_allow_internal
  id = "temporal-system/allow-temporal-internal"
}
removed {
  from = kubernetes_network_policy.temporal_allow_internal
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_network_policy_v1.temporal_allow_monitoring
  id = "temporal-system/allow-monitoring"
}
removed {
  from = kubernetes_network_policy.temporal_allow_monitoring
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_network_policy_v1.temporal_default_deny
  id = "temporal-system/default-deny-all"
}
removed {
  from = kubernetes_network_policy.temporal_default_deny
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_secret_v1.app_config
  id = "craftedsignal/craftedsignal-config"
}
removed {
  from = kubernetes_secret.app_config
  lifecycle {
    destroy = false
  }
}
# Non-destructive ownership handoffs. Preserve the existing runtime Secrets;
# their values must not be regenerated during this Terraform migration.
removed {
  from = kubernetes_secret.app_credentials
  lifecycle {
    destroy = false
  }
}
removed {
  from = kubernetes_secret.app_license_key
  lifecycle {
    destroy = false
  }
}
removed {
  from = kubernetes_secret.temporal_db_credentials
  lifecycle {
    destroy = false
  }
}
removed {
  from = kubernetes_secret_v1.app_credentials
  lifecycle {
    destroy = false
  }
}
removed {
  from = kubernetes_secret_v1.app_license_key
  lifecycle {
    destroy = false
  }
}
removed {
  from = random_password.master_secret
  lifecycle {
    destroy = false
  }
}
import {
  to = kubernetes_service_account_v1.temporal
  id = "temporal-system/temporal"
}
removed {
  from = kubernetes_service_account.temporal
  lifecycle {
    destroy = false
  }
}
