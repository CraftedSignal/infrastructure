# gcp-infrastructure/terraform/environments/prod/variables.tf
variable "project_id" {
  description = "GCP project ID for prod environment"
  type        = string
  default     = "craftedsignal-prod"
}

variable "region" {
  description = "GCP region"
  type        = string
  default     = "europe-west1"
}

variable "workload_identity_pool_name" {
  description = "Workload Identity Pool name from shared project"
  type        = string
  default     = "projects/671785339580/locations/global/workloadIdentityPools/github-actions"
}

variable "public_identity_prepared" {
  description = "Prepare separate public workflow bindings; the shared public pool must remain disabled until authorized."
  type        = bool
  default     = false
}

variable "github_repo" {
  description = "GitHub repository (org/repo format)"
  type        = string
  default     = "CraftedSignal/infrastructure"
}

variable "authorized_networks" {
  description = <<-EOT
    Authorized networks for GKE master access. Each terraform apply rewrites
    this list verbatim, so any CIDR added ad-hoc with `gcloud container
    clusters update` is wiped on the next apply. Override via
    TF_VAR_authorized_networks or a *.auto.tfvars file when extra IPs need
    to be allowed.
  EOT
  type = list(object({
    cidr = string
    name = string
  }))
  # Require an explicit private value: omission must never erase existing CIDRs.
  # An explicitly empty list means no public control-plane IP clients.

  validation {
    condition = alltrue([
      for network in var.authorized_networks :
      can(cidrnetmask(network.cidr)) && try(tonumber(split("/", network.cidr)[1]) >= 24, false)
    ])
    error_message = "Control-plane operator networks must be valid IPv4 CIDRs of /24 or narrower; use an empty list for no public IP clients."
  }
}

variable "waf_enable_endpoint_throttles" {
  description = "Keep true normally. During a priority migration at the advanced-rule quota, apply false to remove legacy endpoint throttles, then true to restore them after the WAF. Global/reporting limits remain active."
  type        = bool
  default     = true
}

variable "gke_rbac_security_group" {
  description = "Google Groups for GKE security group used for Kubernetes RBAC."
  type        = string
  default     = "gke-security-groups@craftedsignal.io"
}

variable "app_domain" {
  description = "Application domain"
  type        = string
  default     = "app.craftedsignal.io"
}

variable "shared_project_id" {
  description = "GCP project that hosts the shared artifact registry."
  type        = string
  default     = "craftedsignal-shared"
}

variable "ti_bot_data_disk_name" {
  description = "Existing zonal Persistent Disk backing the production ti-bot-data PVC. Update only during a controlled snapshot restore."
  type        = string
  default     = "pvc-cad0a548-9ba0-427c-8405-f348823d5863"

  validation {
    condition     = can(regex("^pvc-[0-9a-f-]+$", var.ti_bot_data_disk_name))
    error_message = "ti_bot_data_disk_name must be the GKE-provisioned pvc-* disk name."
  }
}

variable "ti_bot_data_disk_zone" {
  description = "Zone containing the Persistent Disk backing the production ti-bot-data PVC."
  type        = string
  default     = "europe-west1-c"

  validation {
    condition     = can(regex("^europe-west1-[a-z]$", var.ti_bot_data_disk_zone))
    error_message = "ti_bot_data_disk_zone must be a zone in europe-west1."
  }
}

# --- feed-notifier inputs ------------------------------------------------

variable "feed_notifier_create_firestore" {
  description = <<-EOT
    Set false if a Firestore Native database already exists in this
    project (managed elsewhere). One database per project.
  EOT
  type        = bool
  default     = true
}

variable "feed_notifier_site_origin" {
  description = "Public origin allowed to call the notifier API (CORS)."
  type        = string
  default     = "https://feed.craftedsignal.io"
}

variable "feed_notifier_public_invocation" {
  description = <<-EOT
    Allow allUsers to invoke Cloud Run directly. Org policy
    `iam.allowedPolicyMemberDomains` may block this; default false. When
    a Global LB is in front (var.feed_notifier_domain set), the LB is
    the public surface and direct invocation should stay closed anyway.
  EOT
  type        = bool
  default     = false
}

variable "feed_notifier_domain" {
  description = "Custom domain in front of the notifier (e.g. notify.craftedsignal.io). When set, creates a Global HTTPS LB with Cloud Armor + reCAPTCHA in front."
  type        = string
  default     = "notify.craftedsignal.io"
}

variable "feed_notifier_service_url" {
  description = "Public URL used in verification + unsubscribe email links. Set to https://<domain> when domain is non-empty, else the Cloud Run *.run.app URL."
  type        = string
  default     = "https://notify.craftedsignal.io"
}

# --- error-reporting inputs -------------------------------------------------

variable "error_reporting_container_image" {
  description = "Artifact Registry image URI for the error-reporting ingestor"
  type        = string
  default     = "europe-west1-docker.pkg.dev/craftedsignal-shared/error-reporting/function@sha256:ed884c6231334e09b954d0af6c4a53b68afc516cad76911091a34580ef48d77a"
}

# --- downloads inputs ---------------------------------------------------------

variable "downloads_domain" {
  description = "Public host of the download gate for on-prem license holders."
  type        = string
  default     = "downloads.craftedsignal.io"
}

variable "downloads_container_image" {
  description = <<-EOT
    Artifact Registry image for the download gate, pinned by digest
    (europe-west1-docker.pkg.dev/craftedsignal-shared/downloads/downloads@sha256:...).
    Empty until the downloads release workflow has published its first image:
    the service, its load balancer and its DNS record are created once a
    scanned digest is committed here. Add the matching pin to
    tools/runtime-security/config.json in the same change.
  EOT
  type        = string
  default     = ""
}

# The App IDs are required only when downloads is enabled. Private keys go
# to Secret Manager and never through Terraform.

variable "downloads_github_app_id" {
  description = "ID of the GitHub App through which the download gate reads CraftedSignal/releases."
  type        = string
  default     = ""
  validation {
    condition     = !var.enable_downloads || can(regex("^[0-9]+$", var.downloads_github_app_id))
    error_message = "Enable downloads only with a numeric downloads_github_app_id."
  }
}

variable "downloads_github_installation_id" {
  description = "Installation ID of the releases GitHub App on the CraftedSignal organization."
  type        = string
  default     = ""
  validation {
    condition     = !var.enable_downloads || can(regex("^[0-9]+$", var.downloads_github_installation_id))
    error_message = "Enable downloads only with a numeric downloads_github_installation_id."
  }
}

variable "downloads_licenses_github_app_id" {
  description = "ID of the GitHub App through which the download gate reads the active-license list in CraftedSignal/licensing."
  type        = string
  default     = ""
  validation {
    condition     = !var.enable_downloads || can(regex("^[0-9]+$", var.downloads_licenses_github_app_id))
    error_message = "Enable downloads only with a numeric downloads_licenses_github_app_id."
  }
}

variable "downloads_licenses_github_installation_id" {
  description = "Installation ID of the licenses GitHub App on the CraftedSignal organization."
  type        = string
  default     = ""
  validation {
    condition     = !var.enable_downloads || can(regex("^[0-9]+$", var.downloads_licenses_github_installation_id))
    error_message = "Enable downloads only with a numeric downloads_licenses_github_installation_id."
  }
}

variable "downloads_public_invocation" {
  description = <<-EOT
    Grant allUsers the Cloud Run invoker on the download gate. Org policy
    `iam.allowedPolicyMemberDomains` blocks this unless the service carries
    the project's `public_access=true` tag; default false, as for
    var.feed_notifier_public_invocation.
  EOT
  type        = bool
  default     = false
}

variable "downloads_public_access_tag_value" {
  description = "Existing `public_access=true` tag value (tagValues/<id>) bound to the download gate when downloads_public_invocation is true. Empty binds no tag."
  type        = string
  default     = ""
}

variable "slack_channel" {
  description = "Slack channel for alerts"
  type        = string
  default     = "#alerts-prod"
}

variable "allowed_policy_member_domains" {
  description = "Cloud Identity / Workspace customer IDs allowed in IAM policies"
  type        = list(string)
  default     = ["C01hqdqol"]
}

variable "allowed_resource_locations" {
  description = "Allowed GCP resource locations"
  type        = list(string)
  # eu: Threat Bot's Vertex AI batch jobs. Gemini Flash-Lite isn't served in
  # europe-west1, only in the eu multi-region.
  default = ["in:europe-west1-locations", "eu"]
}

variable "enable_workload_identity_bindings" {
  description = "Enable GKE Workload Identity bindings (set false for initial bootstrap before GKE exists)"
  type        = bool
  default     = true
}

variable "enable_confidential_gke_nodes" {
  description = "Enable Confidential GKE Nodes for the prod Autopilot cluster. Leave false until the existing cluster can be safely recreated or migrated."
  type        = bool
  default     = false
}

variable "binary_authorization_enforcement_mode" {
  description = "Production admission blocks unattested first-party images. Reviewed vendor digests are approved separately from the same committed chart pins."
  type        = string
  default     = "ENFORCED_BLOCK_AND_AUDIT_LOG"

  validation {
    condition     = contains(["DRYRUN_AUDIT_LOG_ONLY", "ENFORCED_BLOCK_AND_AUDIT_LOG"], var.binary_authorization_enforcement_mode)
    error_message = "binary_authorization_enforcement_mode must be DRYRUN_AUDIT_LOG_ONLY or ENFORCED_BLOCK_AND_AUDIT_LOG."
  }
}

variable "application_encryption" {
  description = "Application-level encryption KEK, key-broker identity, and optional Confidential Space attestation settings."
  type = object({
    platform_kek_name                   = optional(string, "platform-kek")
    grant_runtime_service_accounts      = optional(bool, false)
    runtime_services                    = optional(list(string), ["app", "worker"])
    create_key_broker_service_account   = optional(bool, true)
    key_broker_service_account_id       = optional(string, "cs-key-broker")
    key_broker_service_account_email    = optional(string)
    key_broker_kms_role                 = optional(string, "roles/cloudkms.cryptoKeyEncrypterDecrypter")
    key_broker_kubernetes_namespace     = optional(string, "craftedsignal")
    key_broker_kubernetes_service_name  = optional(string, "craftedsignal-key-broker")
    enable_key_broker_workload_identity = optional(bool, true)
    confidential_space_attestation = optional(object({
      enabled                    = optional(bool, false)
      pool_id                    = optional(string)
      provider_id                = optional(string, "attestation-verifier")
      issuer_uri                 = optional(string, "https://confidentialcomputing.googleapis.com")
      allowed_image_digests      = optional(list(string), [])
      signing_key_fingerprints   = optional(list(string), [])
      allowed_service_accounts   = optional(list(string), [])
      grant_platform_kek_decrypt = optional(bool, false)
    }), {})
  })
  default = {}
}

variable "billing_account_id" {
  description = "Existing GCP billing account ID allowlisted by the budget Slack handler. Required for production deployment."
  type        = string
  default     = ""
}

# --- Cloudflare DNS ---

variable "cloudflare_api_token" {
  description = "Cloudflare API token with DNS edit permissions"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "slack_webhook_token_revision" {
  description = "Increment after rotating slack-webhook-token so its write-only notification-channel token is refreshed."
  type        = string
  default     = "1"
}

variable "error_reporting_slack_webhook_revision" {
  description = "Increment after rotating the error-reporting Slack webhook so its write-only notification-channel token is refreshed."
  type        = string
  default     = "1"
}

variable "cloudflare_zone_id" {
  description = "Cloudflare zone ID for craftedsignal.io."
  type        = string
  default     = "eb68ae88e571ba23367742005a44a591"
}

variable "human_operator_email" {
  description = "Daily human operator for production IAM, PAM, Access Approval, and operational notifications. Configure through private deployment inputs."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", var.human_operator_email))
    error_message = "human_operator_email must be an explicitly configured email address."
  }
}

variable "gmail_delegated_subject" {
  description = "Workspace user used for Gmail domain-wide delegation by platform and feed email. Configure through private deployment inputs."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", var.gmail_delegated_subject))
    error_message = "gmail_delegated_subject must be an explicitly configured email address."
  }
}

variable "enable_downloads" {
  description = "Enable the download gate after its GitHub Apps and private credentials are provisioned."
  type        = bool
  default     = false
}

variable "billing_budget_id" {
  description = "UUID of the existing monthly billing budget allowlisted by the Slack handler. Configure through deployment inputs."
  type        = string
  default     = ""
}

variable "budget_publisher_drs" {
  description = "Operator-prepared immutable budget topic tag IDs and separate SHA256-bound guard and later legacy-override propagation evidence. Null preserves existing DRS."
  type = object({
    tag_key_id   = string
    tag_value_id = string
    migration_evidence = optional(object({
      enforced_at = string
      verified_at = string
      sha256      = string
    }))
    publisher_evidence = optional(object({
      enforced_at = string
      verified_at = string
      sha256      = string
    }))
  })
  # Independent native guard and later legacy-override propagation bookends.
  # The exact normal publisher may proceed only with both verified receipts.
  default = {
    tag_key_id   = "tagKeys/281476308084482"
    tag_value_id = "tagValues/281484573403509"
    migration_evidence = {
      enforced_at = "2026-12-21T20:51:28.944060Z"
      verified_at = "2026-12-21T21:11:43.375328Z"
      sha256      = "6758bfc15568e8ce562d97bfb556b83b36f005be5417189d13c445cc40038f9e"
    }
    publisher_evidence = {
      enforced_at = "2026-12-21T21:29:15.302801Z"
      verified_at = "2026-12-21T21:45:40.318473Z"
      sha256      = "a08bef2f5aac01b28f4ca0f5e944a52a807e8f9e22accdf6f2dc7430a1d33920"
    }
  }
}
