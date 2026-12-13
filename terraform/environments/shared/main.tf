# gcp-infrastructure/terraform/environments/shared/main.tf
terraform {
  required_version = ">= 1.11.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.9"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.14.2"
    }
  }

  backend "gcs" {
    bucket = "craftedsignal-tfstate-shared-671785339580"
    prefix = "shared"
  }
}

provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id
}

# Artifact Registry for container images
resource "google_artifact_registry_repository" "containers" {
  location      = var.region
  repository_id = "craftedsignal"
  description   = "CraftedSignal container images"
  format        = "DOCKER"

  # Application and TI-bot release workflows scan fixable HIGH/CRITICAL
  # vulnerabilities and secrets before push. Keep managed scanning enabled by
  # default for other repositories while avoiding duplicate per-image charges
  # on this high-volume repository.
  vulnerability_scanning_config {
    enablement_config = "DISABLED"
  }

  # Cleanup was observed in dry-run before enforcement. Tagged releases are
  # always retained and the three newest versions per package remain
  # available, so running and designated rollback digests stay protected.
  cleanup_policy_dry_run = false

  # Keep every tagged image (releases) and the three most recent untagged
  # ones per package; everything else older than a week gets reaped. Without
  # the explicit Delete rule the KEEP rules alone never remove anything, so
  # the repo previously grew unbounded (4GB observed before cleanup).
  cleanup_policies {
    id     = "keep-tagged"
    action = "KEEP"
    condition {
      tag_state = "TAGGED"
    }
  }

  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"
    most_recent_versions {
      keep_count = 3
    }
  }

  cleanup_policies {
    id     = "delete-old-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "604800s" # 7 days
    }
  }
}

# Retain Container Scanning for repositories that use the provider default.
resource "google_project_service" "container_scanning" {
  project = var.project_id
  service = "containerscanning.googleapis.com"
}

# Enable Cloud Asset Inventory API
resource "google_project_service" "cloud_asset" {
  project            = var.project_id
  service            = "cloudasset.googleapis.com"
  disable_on_destroy = false
}

# Artifact Registry repository for the error-reporting Cloud Function image
resource "google_artifact_registry_repository" "error_reporting" {
  location      = var.region
  repository_id = "error-reporting"
  description   = "Hardened container image for the CraftedSignal error-reporting ingestor"
  format        = "DOCKER"

  cleanup_policies {
    id     = "keep-tagged"
    action = "KEEP"
    condition {
      tag_state = "TAGGED"
    }
  }

  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"
    most_recent_versions {
      keep_count = 3
    }
  }

  cleanup_policies {
    id     = "delete-old-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "604800s" # 7 days
    }
  }
}

# Allow the prod Cloud Run service agent to pull the error-reporting image
# from the shared project.
resource "google_artifact_registry_repository_iam_member" "error_reporting_prod_reader" {
  project    = var.project_id
  location   = google_artifact_registry_repository.error_reporting.location
  repository = google_artifact_registry_repository.error_reporting.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:service-${google_project.prod.number}@serverless-robot-prod.iam.gserviceaccount.com"
}

locals {
  # Cloud Run checks both its service agent and the deployment principal when
  # a service references an image in another project. Keep the deployer's
  # access on only the three repositories used by prod Cloud Run services.
  prod_terraform_service_account = "sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"
  effective_github_repository_ids = merge(var.github_repository_ids, var.enable_downloads ? {
    (var.downloads_github_repo) = var.downloads_github_repository_id
  } : {})
  artifact_registry_reader_bindings = merge(
    {
      for service_account in var.artifact_registry_reader_service_accounts : service_account => {
        repository      = google_artifact_registry_repository.containers.name
        service_account = service_account
      }
    },
    {
      "prod-terraform-containers" = {
        repository      = google_artifact_registry_repository.containers.name
        service_account = local.prod_terraform_service_account
      }
      "prod-terraform-error-reporting" = {
        repository      = google_artifact_registry_repository.error_reporting.name
        service_account = local.prod_terraform_service_account
      }
    },
    var.enable_downloads ? {
      "prod-terraform-downloads" = {
        repository      = google_artifact_registry_repository.downloads[0].name
        service_account = local.prod_terraform_service_account
      }
    } : {},
  )
}

# Cross-project pull access for GKE nodes and Cloud Run deployment principals
# in environment projects. Existing service-account keys remain stable so
# adding the repository-specific deployer grants does not churn IAM state.
resource "google_artifact_registry_repository_iam_member" "readers" {
  for_each = local.artifact_registry_reader_bindings

  location   = google_artifact_registry_repository.containers.location
  repository = each.value.repository
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${each.value.service_account}"
}

# Workload Identity Pool for GitHub Actions
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github-actions"
  display_name              = "GitHub Actions"
  description               = "Workload Identity Pool for GitHub Actions CI/CD"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-provider"
  display_name                       = "GitHub Provider"

  attribute_mapping = {
    "google.subject"         = "assertion.sub"
    "attribute.actor"        = "assertion.actor"
    "attribute.repository"   = "assertion.repository"
    "attribute.ref"          = "assertion.ref"
    "attribute.workflow_ref" = "assertion.workflow_ref"
    "attribute.run_id"       = "'run_id' in assertion ? assertion.run_id : 'missing'"
  }

  # The public error-reporting repository may publish only through its exact
  # canonical main release workflow. Other repositories remain private; the
  # rebuilt infrastructure identity retains its reviewed event and run gates.
  attribute_condition = "assertion.repository_owner_id == '${var.github_repository_owner_id}' && assertion.ref == 'refs/heads/main' && (${join(" || ", concat([for name, id in local.effective_github_repository_ids : name == "CraftedSignal/error-reporting" && id == "1314699464" ? "(assertion.repository == '${name}' && assertion.repository_id == '${id}' && assertion.repository_owner_id == '217312886' && assertion.repository_visibility == 'public' && assertion.workflow_ref == 'CraftedSignal/error-reporting/.github/workflows/release.yml@refs/heads/main' && assertion.event_name == 'workflow_dispatch')" : "(assertion.repository == '${name}' && assertion.repository_id == '${id}' && assertion.repository_visibility == 'private')"], var.infrastructure_rebuild_cutover_enabled ? ["(assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1477651392' && assertion.repository_visibility == 'private' && (assertion.event_name == 'push' || assertion.event_name == 'workflow_dispatch' || assertion.event_name == 'schedule'))"] : []))}) && (assertion.repository_id != '1477651392' || (attribute.run_id != 'missing' && attribute.run_id != '46638290725'))"

  lifecycle {
    precondition {
      condition = toset(keys(local.effective_github_repository_ids)) == toset(concat([
        var.github_repo,
        var.error_reporting_github_repo,
        var.platform_github_repo,
      ], var.enable_downloads ? [var.downloads_github_repo] : []))
      error_message = "Every admitted repository must have an immutable ID; the trust map cannot admit additional repositories."
    }
    precondition {
      condition = !var.infrastructure_rebuild_cutover_enabled || (
        var.github_repo == "CraftedSignal/infrastructure" &&
        var.github_repository_owner_id == "217312886" &&
        lookup(var.github_repository_ids, "CraftedSignal/infrastructure", "") == "1155322151"
      )
      error_message = "The temporary rebuild transition requires the exact original canonical repository and owner identities."
    }
  }

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

# --- Error Reporting CI Service Account (shared) ---

resource "google_service_account" "error_reporting" {
  project      = var.project_id
  account_id   = "sa-error-reporting"
  display_name = "Error Reporting CI"
  description  = "Service account for the error-reporting GitHub Actions release workflow"
}

resource "google_project_iam_member" "error_reporting_artifact_writer" {
  project = var.project_id
  role    = "roles/artifactregistry.writer"
  member  = "serviceAccount:${google_service_account.error_reporting.email}"
}

# GitHub's live OIDC settings use immutable subjects for this repository.
# Verified nonsecret IDs on 2026-11-13: CraftedSignal owner 217312886,
# error-reporting repository 1314699464. Bind this exact identity, not all refs.
locals {
  error_reporting_oidc_subject_prefix = "repo:CraftedSignal@217312886/error-reporting@1314699464"
}

resource "google_service_account_iam_member" "error_reporting_workload_identity" {
  service_account_id = google_service_account.error_reporting.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/${local.error_reporting_oidc_subject_prefix}:ref:refs/heads/main"
}

# --- Platform release and application image verification (shared) ---

# The platform repository publishes immutable release tags directly to
# Artifact Registry. GitHub receives no key: OIDC can impersonate this writer
# only from the platform main branch, and the writer is scoped to one repo.
resource "google_service_account" "platform_release" {
  project      = var.project_id
  account_id   = "sa-platform-release"
  display_name = "Platform Release CI"
  description  = "Keyless GitHub Actions publisher for platform release images"
}

resource "google_artifact_registry_repository_iam_member" "platform_release_writer" {
  project    = var.project_id
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.platform_release.email}"
}

resource "google_service_account_iam_member" "platform_release_workload_identity" {
  service_account_id = google_service_account.platform_release.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:${var.platform_github_repo}:ref:refs/heads/main"
}

# Deployment verifies and pins an existing Artifact Registry tag. Keep that
# read path separate from both the publisher and the Terraform administrator.
resource "google_service_account" "app_image_deploy" {
  project      = var.project_id
  account_id   = "sa-app-image-deploy"
  display_name = "Application Image Deploy Verifier"
  description  = "Keyless GitHub Actions reader for immutable application deployment images"
}

resource "google_artifact_registry_repository_iam_member" "app_image_deploy_reader" {
  project    = var.project_id
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.app_image_deploy.email}"
}

resource "google_service_account_iam_member" "app_image_deploy_workload_identity" {
  service_account_id = google_service_account.app_image_deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-app.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [google_iam_workload_identity_pool_provider.github]
}

# --- Terraform Service Account (shared) ---

resource "google_service_account" "terraform" {
  account_id   = "sa-terraform-shared"
  display_name = "Terraform Service Account (shared)"
  description  = "Service account for Terraform infrastructure management - shared resources"
  project      = var.project_id
}

resource "google_project_iam_member" "terraform" {
  for_each = toset(concat(
    [
      "roles/artifactregistry.admin",        # Container registry
      "roles/iam.workloadIdentityPoolAdmin", # Workload Identity pools + providers
    ],
    var.remove_shared_project_storage_admin ? [] : ["roles/storage.admin"],
  ))

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

# Terraform administration is exclusive to the signed deploy-infra main workflow.
# Keep google.subject unchanged above for VPC-SC principal compatibility.
resource "google_service_account_iam_member" "terraform_workload_identity" {
  service_account_id = google_service_account.terraform.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/deploy-infra.yml@refs/heads/main"

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [google_iam_workload_identity_pool_provider.github]
}

# Production may read and mutate only its own state/lock prefix. Listing is a
# separate bucket-level grant because GCS cannot filter IAM list permission by
# object prefix. Separate buckets are needed to isolate object-name metadata.
resource "google_storage_bucket_iam_member" "prod_terraform_state" {
  count  = var.state_backends_migrated ? 0 : 1
  bucket = "craftedsignal-tfstate"
  role   = google_project_iam_custom_role.prod_state_objects[0].id
  member = "serviceAccount:sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"

  condition {
    title       = "production-state-objects"
    description = "Production state and lock objects only."
    expression  = "resource.name.startsWith('projects/_/buckets/craftedsignal-tfstate/objects/prod/')"
  }

  depends_on = [google_storage_bucket_iam_member.prod_terraform_state_listing]

  lifecycle {
    create_before_destroy = true
  }
}

# ==============================================================================
# Production Project
# ==============================================================================

resource "google_project" "prod" {
  name            = "CraftedSignal Production"
  project_id      = var.prod_project_id
  org_id          = var.org_id
  billing_account = var.billing_account

  labels = {
    environment = "prod"
    managed-by  = "terraform"
  }
}

# Enable required APIs on the prod project
resource "google_project_service" "prod" {
  for_each = toset([
    "compute.googleapis.com",
    "container.googleapis.com",
    "sqladmin.googleapis.com",
    "cloudkms.googleapis.com",
    "secretmanager.googleapis.com",
    "monitoring.googleapis.com",
    "logging.googleapis.com",
    "binaryauthorization.googleapis.com",
    "containeranalysis.googleapis.com",
    "dns.googleapis.com",
    "servicenetworking.googleapis.com",
    "pubsub.googleapis.com",
    "recaptchaenterprise.googleapis.com",
    "storage.googleapis.com",
    "iam.googleapis.com",
    "iap.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "serviceusage.googleapis.com",
    "cloudasset.googleapis.com",
    "aiplatform.googleapis.com",
  ])

  project            = google_project.prod.project_id
  service            = each.value
  disable_on_destroy = false
}

# Pre-create secrets that prod environment reads as data sources
resource "google_secret_manager_secret" "prod_slack_webhook" {
  secret_id = "slack-webhook-token"
  project   = google_project.prod.project_id

  replication {
    auto {}
  }

  topics {
    name = google_pubsub_topic.secret_rotation.id
  }

  rotation {
    next_rotation_time = local.secret_rotation_next_time
    rotation_period    = "5184000s"
  }

  depends_on = [
    google_project_service.prod["secretmanager.googleapis.com"],
    time_sleep.secret_rotation_publisher_propagation,
  ]
}

resource "google_secret_manager_secret" "prod_license_key" {
  secret_id = "craftedsignal-license-key"
  project   = google_project.prod.project_id

  replication {
    auto {}
  }

  topics {
    name = google_pubsub_topic.secret_rotation.id
  }

  rotation {
    next_rotation_time = local.secret_rotation_next_time
    rotation_period    = "5184000s"
  }

  depends_on = [
    google_project_service.prod["secretmanager.googleapis.com"],
    time_sleep.secret_rotation_publisher_propagation,
  ]
}

# ==============================================================================
# Organization-level domain restriction
# ==============================================================================

resource "google_project_service" "orgpolicy" {
  project            = var.project_id
  service            = "orgpolicy.googleapis.com"
  disable_on_destroy = false
}

resource "google_org_policy_policy" "org_allowed_policy_member_domains" {
  name   = "organizations/${var.org_id}/policies/iam.allowedPolicyMemberDomains"
  parent = "organizations/${var.org_id}"

  spec {
    rules {
      values {
        # Preserve the existing second customer when reconciling the organization
        # policy; earlier configurations explicitly supported an additional ID.
        allowed_values = ["C01hqdqol", "C04flpe7r"]
      }
    }
  }

  depends_on = [google_project_service.orgpolicy]
}

# ==============================================================================
# Billing Account IAM
# ==============================================================================

resource "google_project_service" "cloudbilling" {
  project            = var.project_id
  service            = "cloudbilling.googleapis.com"
  disable_on_destroy = false
}

resource "google_billing_account_iam_member" "billing_administrator" {
  billing_account_id = var.billing_account
  role               = "roles/billing.admin"
  member             = "user:${var.billing_administrator_email}"

  depends_on = [
    google_project_service.cloudbilling,
    google_org_policy_policy.org_allowed_policy_member_domains,
  ]
}

# ==============================================================================
# Billing Budget
# ==============================================================================

resource "google_project_service" "billing_budgets" {
  project            = var.project_id
  service            = "billingbudgets.googleapis.com"
  disable_on_destroy = false
}

# Email notification channel for budget alerts
resource "google_monitoring_notification_channel" "billing_email" {
  project      = var.project_id
  display_name = "Billing Alerts Email"
  enabled      = false
  type         = "email"

  labels = {
    email_address = var.billing_alert_email
  }
}

resource "google_billing_budget" "monthly" {
  billing_account = var.billing_account
  display_name    = "Monthly Budget - All Projects (${var.monthly_budget_eur} EUR)"

  budget_filter {
    # Cloud Billing stores budget project filters by project number.
    projects = [
      "projects/671785339580", # craftedsignal-shared
      "projects/589210153874", # craftedsignal-prod
    ]
    credit_types_treatment = "INCLUDE_ALL_CREDITS"
  }

  amount {
    specified_amount {
      currency_code = "EUR"
      units         = var.monthly_budget_eur
    }
  }

  # Alert at 50%
  threshold_rules {
    threshold_percent = 0.5
    spend_basis       = "CURRENT_SPEND"
  }

  # Alert at 80%
  threshold_rules {
    threshold_percent = 0.8
    spend_basis       = "CURRENT_SPEND"
  }

  # Alert at 100%
  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "CURRENT_SPEND"
  }

  # Alert as soon as the month is forecast to exceed the budget, so an overrun
  # shows up early in the month instead of once it has already happened.
  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "FORECASTED_SPEND"
  }

  all_updates_rule {
    # Native threshold/forecast fields require a real email option. Retain the
    # established disabled channel; do not use fake recipients or remove rules.
    monitoring_notification_channels = [google_monitoring_notification_channel.billing_email.name]
    disable_default_iam_recipients   = true
    enable_project_level_recipients  = false
    pubsub_topic                     = "projects/${var.prod_project_id}/topics/billing-budget-alerts-prod"
    schema_version                   = "1.0"
  }

  depends_on = [google_project_service.billing_budgets]
}
