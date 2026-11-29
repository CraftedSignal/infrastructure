# terraform/modules/downloads/variables.tf

variable "project_id" {
  description = "GCP project ID where Cloud Run + Firestore live."
  type        = string
}

variable "project_number" {
  description = "Number of the GCP project, which names the Cloud Run service in a tag binding."
  type        = string
}

variable "region" {
  description = "GCP region for Cloud Run + Firestore."
  type        = string
  default     = "europe-west1"
}

variable "environment" {
  description = "Environment name (prod). Resources are namespaced by it."
  type        = string
}

variable "image" {
  description = <<-EOT
    Full container image reference pinned to a SHA-256 digest (e.g.
    europe-west1-docker.pkg.dev/craftedsignal-shared/downloads/downloads@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef).
    Empty until the first image is published: the service, its load balancer
    and its alerts are created only once an image is pinned.
  EOT
  type        = string

  validation {
    condition     = var.image == "" || can(regex("^[^@[:space:]]+/[^@[:space:]]+@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be empty or a registry/repository reference pinned with @sha256: followed by 64 lowercase hexadecimal characters."
  }
}

variable "domain" {
  description = <<-EOT
    Public host of the download gate (e.g. downloads.craftedsignal.io). The
    module creates a Global External HTTPS Load Balancer with a serverless NEG
    into Cloud Run and a managed SSL certificate for it. You still need to
    point an A record for the domain at the output `load_balancer_ip`.
  EOT
  type        = string
}

# --- GitHub Apps ----------------------------------------------------------

variable "github_app_id" {
  description = "ID of the GitHub App that reads the releases repository."
  type        = string

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_app_id))
    error_message = "github_app_id must be a numeric GitHub App ID."
  }
}

variable "github_installation_id" {
  description = "Installation ID of the releases GitHub App on the organization."
  type        = string

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_installation_id))
    error_message = "github_installation_id must be a numeric GitHub App installation ID."
  }
}

variable "github_repo" {
  description = "Repository (owner/name) whose releases the gate serves."
  type        = string
  default     = "CraftedSignal/releases"
}

variable "licenses_github_app_id" {
  description = "ID of the GitHub App that reads the active-license list."
  type        = string

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.licenses_github_app_id))
    error_message = "licenses_github_app_id must be a numeric GitHub App ID."
  }
}

variable "licenses_github_installation_id" {
  description = "Installation ID of the licenses GitHub App on the organization."
  type        = string

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.licenses_github_installation_id))
    error_message = "licenses_github_installation_id must be a numeric GitHub App installation ID."
  }
}

variable "licenses_repo" {
  description = "Repository (owner/name) that publishes the active-license list."
  type        = string
  default     = "CraftedSignal/licensing"
}

variable "licenses_path" {
  description = "Path of the active-license list inside licenses_repo."
  type        = string
  default     = "active-licenses.json"
}

variable "daily_download_limit" {
  description = "Downloads one license may start per day."
  type        = number
  default     = 20
}

variable "trusted_proxy_ranges" {
  description = <<-EOT
    Proxy addresses and CIDR blocks in front of the service, besides the load
    balancer's own forwarding-rule address, which the module appends. The
    defaults are Google's front-end ranges, as the application configures them.
  EOT
  type        = list(string)
  default     = ["130.211.0.0/22", "35.191.0.0/16"]
}

# --- Runtime sizing -------------------------------------------------------

variable "min_instances" {
  description = "Cloud Run minimum instances (0 = scale to zero)."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "Cloud Run maximum instances."
  type        = number
  default     = 2
}

variable "cpu_limit" {
  description = "Cloud Run CPU limit per instance."
  type        = string
  default     = "1"
}

variable "memory_limit" {
  description = "Cloud Run memory limit per instance."
  type        = string
  default     = "256Mi"
}

variable "request_timeout_seconds" {
  description = "Longest a single request (one download) may run, in seconds."
  type        = number
  default     = 900
}

# --- Secrets, edge and alerting -------------------------------------------

variable "secret_rotation_topic" {
  description = "Full Pub/Sub topic resource name for Secret Manager rotation events. Empty disables rotation scheduling."
  type        = string
  default     = ""
}

variable "secret_rotation_next_time" {
  description = "RFC3339 time for the first Secret Manager rotation event. Empty disables rotation scheduling."
  type        = string
  default     = ""
}

variable "security_policy_id" {
  description = "Existing shared Cloud Armor policy ID attached to the backend service."
  type        = string
}

variable "ssl_policy_id" {
  description = "Optional Compute SSL policy ID for the public HTTPS proxy."
  type        = string
  default     = ""
}

variable "public_invocation" {
  description = <<-EOT
    Allow unauthenticated invocation of Cloud Run (the `allUsers` invoker).
    The gate authenticates license holders itself, so its routes have to be
    reachable through the load balancer without a Google identity.
  EOT
  type        = bool
  default     = false
}

variable "public_access_tag_value" {
  description = "Existing `public_access=true` tag value (tagValues/<id>) to bind to the service so the org policy accepts the allUsers invoker. Empty binds no tag."
  type        = string
  default     = ""

  validation {
    condition     = var.public_access_tag_value == "" || can(regex("^tagValues/[0-9]+$", var.public_access_tag_value))
    error_message = "public_access_tag_value must be empty or of the form tagValues/<numeric ID>."
  }
}

variable "notification_channels" {
  description = "Monitoring notification channels for the 5xx and error-log alerts."
  type        = list(string)
}
