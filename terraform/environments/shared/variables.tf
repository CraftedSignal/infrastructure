# gcp-infrastructure/terraform/environments/shared/variables.tf
variable "project_id" {
  description = "GCP project ID for shared resources"
  type        = string
}

variable "region" {
  description = "GCP region"
  type        = string
  default     = "europe-west1"
}

variable "github_repo" {
  description = "GitHub repository (org/repo format)"
  type        = string
  default     = "CraftedSignal/infrastructure"
}

variable "infrastructure_rebuild_cutover_enabled" {
  description = "Temporarily authorize the replacement infrastructure repository ID under its canonical name."
  type        = bool
  default     = false
}

variable "github_repository_owner_id" {
  description = "Immutable GitHub organization ID accepted by workload federation."
  type        = string
  default     = "217312886"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_owner_id))
    error_message = "github_repository_owner_id must be a numeric GitHub organization ID."
  }
}

variable "github_repository_ids" {
  description = "Trusted repository names paired with immutable GitHub IDs; update together when adapting the repository inputs."
  type        = map(string)
  # Add the downloads repository and immutable ID only when enabling downloads.
  default = {
    "CraftedSignal/infrastructure"  = "1155322151"
    "CraftedSignal/error-reporting" = "1314699464"
    "CraftedSignal/platform"        = "1125331223"
  }

  validation {
    condition = alltrue([
      for name, id in var.github_repository_ids :
      can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", name)) && can(regex("^[0-9]+$", id))
    ])
    error_message = "Trust entries require owner/repository names and numeric immutable IDs."
  }
}

variable "operator_access_cidrs" {
  description = "Operator IPv4 networks supplied privately for the VPC-SC access level. TEST-NET default permits no routable operator address."
  type        = list(string)
  default     = ["192.0.2.1/32"]

  validation {
    condition = length(var.operator_access_cidrs) > 0 && alltrue([
      for cidr in var.operator_access_cidrs :
      can(cidrnetmask(cidr)) && try(tonumber(split("/", cidr)[1]) >= 24, false)
    ])
    error_message = "Supply at least one valid IPv4 CIDR of /24 or narrower; an empty access-level condition would allow every address."
  }
}

variable "error_reporting_github_repo" {
  description = "GitHub repository for the error-reporting image build"
  type        = string
  default     = "CraftedSignal/error-reporting"
}

variable "platform_github_repo" {
  description = "GitHub repository that publishes the platform release image"
  type        = string
  default     = "CraftedSignal/platform"
}

variable "downloads_github_repo" {
  description = "GitHub repository that publishes the download-gate image"
  type        = string
  default     = "CraftedSignal/downloads"
}

variable "artifact_registry_reader_service_accounts" {
  description = "Service accounts from other projects that need pull access to the container registry"
  type        = list(string)
  default     = []
}

# --- Production Project ---

variable "org_id" {
  description = "GCP organization ID"
  type        = string
}

variable "billing_account" {
  description = "GCP billing account ID"
  type        = string
}

variable "prod_project_id" {
  description = "GCP project ID for production environment"
  type        = string
  default     = "craftedsignal-prod"
}

variable "feed_reader_runtime_identity_ready" {
  description = "Set true only after the optional production reader deployment has created and verified feed-reader-prod; enables its existing get-only perimeter rule without deploying or activating the reader."
  type        = bool
  default     = false
}

variable "state_backends_migrated" {
  description = "Set true only after both Terraform state roots have been migrated to their dedicated buckets."
  type        = bool
  default     = false
}

variable "state_bucket_audit_prepared" {
  description = "Set true only after unexpected-access and organization-sink alerts have been tested; this enables shared bucket-scoped admin."
  type        = bool
  default     = false

  validation {
    condition = (
      !var.state_bucket_audit_prepared ||
      (
        var.state_audit_organization_sink_verified &&
        var.state_audit_organization_sink_writer_identity != ""
      )
    )
    error_message = "The shared state-bucket admin grant requires the independently administered organization sink to be verified and its writer identity configured first."
  }
}

variable "state_audit_organization_sink_verified" {
  description = "Set true only after the organization sink has been checked and controlled access/configuration events reached the expected alerts."
  type        = bool
  default     = false
}

variable "state_audit_organization_sink_writer_identity" {
  description = "Writer identity from the independently administered organization-level Terraform state audit sink; empty until the sink is created and verified."
  type        = string
  default     = ""

  validation {
    condition = (
      var.state_audit_organization_sink_writer_identity == "" ||
      can(regex("^serviceAccount:[^[:space:]]+$", var.state_audit_organization_sink_writer_identity))
    )
    error_message = "state_audit_organization_sink_writer_identity must be empty or a serviceAccount: identity returned by the organization sink."
  }
}

variable "shared_state_backend_migrated" {
  description = "Set true after the shared state root is copied and its old-bucket IAM resources are detached from state."
  type        = bool
  default     = false
}

variable "remove_shared_project_storage_admin" {
  description = "Remove the shared Terraform identity's project-wide Storage Admin grant after both state roots are isolated."
  type        = bool
  default     = false

  validation {
    condition     = !var.remove_shared_project_storage_admin || var.state_backends_migrated
    error_message = "Project-wide Storage Admin can be removed only after both state backends are migrated."
  }
}

variable "monthly_budget_eur" {
  description = "Monthly billing budget in EUR"
  type        = string
  default     = "200"
}

variable "billing_alert_email" {
  description = "Email address for billing budget alerts. Configure through private deployment inputs."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", var.billing_alert_email))
    error_message = "billing_alert_email must be an explicitly configured email address."
  }
}

variable "enable_billing_export_view" {
  description = "Create the cost_by_service_daily BigQuery view. It reads the Cloud Billing export table, so set false when bootstrapping a billing account whose export hasn't landed its first table yet (see billing_export.tf)."
  type        = bool
  default     = true
}

variable "human_operator_email" {
  description = "Daily human operator for shared IAM, VPC access, and rotation notifications. Configure through private deployment inputs."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", var.human_operator_email))
    error_message = "human_operator_email must be an explicitly configured email address."
  }
}

variable "billing_administrator_email" {
  description = "Retained human billing administrator. Configure through private deployment inputs."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$", var.billing_administrator_email))
    error_message = "billing_administrator_email must be an explicitly configured email address."
  }
}

variable "enable_downloads" {
  description = "Enable the download-gate registry and its narrowly scoped federation only after its repository ID is known."
  type        = bool
  default     = false
}

variable "downloads_github_repository_id" {
  description = "Immutable numeric GitHub repository ID for the downloads publisher; required when enabled."
  type        = string
  default     = ""
  validation {
    condition     = !var.enable_downloads || can(regex("^[0-9]+$", var.downloads_github_repository_id))
    error_message = "Set the immutable numeric downloads repository ID before enabling downloads."
  }
}
