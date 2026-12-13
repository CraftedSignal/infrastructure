# gcp-infrastructure/terraform/modules/security/variables.tf
variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "project_number" {
  description = "GCP project number"
  type        = string
}

variable "region" {
  description = "GCP region"
  type        = string
}

variable "environment" {
  description = "Environment name"
  type        = string
}

variable "public_identity_prepared" {
  description = "Prepare separate public identity bindings."
  type        = bool
  default     = false
}

variable "workload_identity_pool_name" {
  description = "Workload Identity Pool resource name"
  type        = string
}

variable "github_repo" {
  description = "GitHub repository (org/repo format)"
  type        = string
  default     = "CraftedSignal/infrastructure"
}

variable "allowed_policy_member_domains" {
  description = "Cloud Identity / Workspace customer IDs allowed in IAM policies"
  type        = list(string)
}

variable "allowed_resource_locations" {
  description = "Allowed GCP resource locations"
  type        = list(string)
  default     = ["in:europe-west1-locations"]
}

variable "enable_workload_identity_bindings" {
  description = "Enable GKE Workload Identity bindings (requires GKE cluster to exist). Set false for initial bootstrap."
  type        = bool
  default     = true
}

variable "enable_access_approval" {
  description = "Enable blocking Access Approval settings for all supported products."
  type        = bool
  default     = false
}

variable "access_approval_approver_email" {
  description = "Email address notified and authorized to approve Google personnel access requests."
  type        = string
  default     = null
  nullable    = true
}

variable "binary_authorization_enforcement_mode" {
  description = "Binary Authorization enforcement mode. Use ENFORCED_BLOCK_AND_AUDIT_LOG only after the deployment pipeline creates attestations for every deployed image digest."
  type        = string
  default     = "DRYRUN_AUDIT_LOG_ONLY"

  validation {
    condition     = contains(["DRYRUN_AUDIT_LOG_ONLY", "ENFORCED_BLOCK_AND_AUDIT_LOG"], var.binary_authorization_enforcement_mode)
    error_message = "binary_authorization_enforcement_mode must be DRYRUN_AUDIT_LOG_ONLY or ENFORCED_BLOCK_AND_AUDIT_LOG."
  }
}

variable "binary_authorization_approved_images" {
  description = "Reviewed vendor images in canonical registry/repository@sha256 form. GKE admission requires digest-only policy patterns; first-party releases must continue to carry build attestations."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for image in var.binary_authorization_approved_images :
      can(regex("^[a-z0-9.-]+/[A-Za-z0-9._/-]+@sha256:[a-f0-9]{64}$", image))
    ])
    error_message = "Vendor approvals must be exact registry/repository@sha256 references; tags and wildcards are forbidden."
  }
}

variable "terraform_secret_payload_secret_ids" {
  description = "Secret Manager secret IDs whose payload Terraform must read while reconciling resources; access is granted per secret, never project-wide."
  type        = set(string)
  default     = []
}

variable "application_encryption" {
  description = "Application-level encryption KEK, runtime IAM, key-broker identity, and optional Confidential Space attestation settings."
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

  validation {
    condition = alltrue([
      for service in var.application_encryption.runtime_services :
      contains(["app", "worker", "temporal"], service)
    ])
    error_message = "application_encryption.runtime_services may contain only app, worker, and temporal."
  }

  validation {
    condition = (
      var.application_encryption.create_key_broker_service_account ||
      var.application_encryption.key_broker_service_account_email != null
    )
    error_message = "application_encryption.key_broker_service_account_email is required when create_key_broker_service_account is false."
  }

  validation {
    condition = contains([
      "roles/cloudkms.cryptoKeyDecrypter",
      "roles/cloudkms.cryptoKeyEncrypterDecrypter",
    ], var.application_encryption.key_broker_kms_role)
    error_message = "application_encryption.key_broker_kms_role must be roles/cloudkms.cryptoKeyDecrypter or roles/cloudkms.cryptoKeyEncrypterDecrypter."
  }

  validation {
    condition = (
      !var.application_encryption.confidential_space_attestation.enabled ||
      length(var.application_encryption.confidential_space_attestation.allowed_image_digests) > 0 ||
      length(var.application_encryption.confidential_space_attestation.signing_key_fingerprints) > 0 ||
      length(var.application_encryption.confidential_space_attestation.allowed_service_accounts) > 0 ||
      var.application_encryption.create_key_broker_service_account ||
      var.application_encryption.key_broker_service_account_email != null
    )
    error_message = "Confidential Space attestation must restrict at least one of allowed_image_digests, signing_key_fingerprints, allowed_service_accounts, or the key-broker service account."
  }

  validation {
    condition = alltrue([
      for digest in var.application_encryption.confidential_space_attestation.allowed_image_digests :
      can(regex("^sha256:[0-9a-f]{64}$", digest))
    ])
    error_message = "Confidential Space allowed image digests must be lower-case sha256:<64 hex> values."
  }

  validation {
    condition = alltrue([
      for fingerprint in var.application_encryption.confidential_space_attestation.signing_key_fingerprints :
      can(regex("^[0-9a-f]{64}$", fingerprint))
    ])
    error_message = "Confidential Space signing key fingerprints must be lower-case 64-character SHA-256 hex fingerprints."
  }
}

variable "enable_downloads" {
  description = "Grant index-management permissions only when the download gate is enabled."
  type        = bool
  default     = false
}

variable "terraform_feed_resources_enabled" {
  description = "Allow Terraform metadata lifecycle for the production feed registry, certificates and dedicated WIF pool; excludes artifact/object contents and token creation."
  type        = bool
  default     = false
}
