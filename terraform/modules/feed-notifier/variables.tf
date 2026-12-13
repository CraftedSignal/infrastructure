# gcp-infrastructure/terraform/modules/feed-notifier/variables.tf

variable "project_id" {
  description = "GCP project ID where Cloud Run + Firestore live."
  type        = string
}

variable "site_backend_service_id" {
  description = "Optional static site backend on the existing notifier load balancer."
  type        = string
  default     = ""
}

variable "reader_backend_service_id" {
  description = "Verified immutable feed API backend, independent of the website default."
  type        = string
  default     = ""
}

variable "reader_api_enabled" {
  description = "Activate permanent API/STIX routes after complete catalog and reader verification."
  type        = bool
  default     = false
  validation {
    condition     = !var.reader_api_enabled || (var.reader_backend_service_id != "" && var.site_backend_service_id != "")
    error_message = "Reader API activation requires both a reader backend and the feed website host backend."
  }
}

variable "certificate_map" {
  description = "Optional fully qualified Certificate Manager map. Attach only after feed and notify certificates are ACTIVE."
  type        = string
  default     = ""
}

variable "region" {
  description = "GCP region for Cloud Run + Firestore."
  type        = string
  default     = "europe-west1"
}

variable "gmail_subject" {
  description = "DWD-impersonated Workspace user the notifier sends as (real mailbox; the From: header uses the alias in smtp_from)."
  type        = string
}

variable "environment" {
  description = "Environment name (prod). Resources are namespaced by it."
  type        = string
}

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

variable "image" {
  description = <<-EOT
    Full container image reference pinned to a SHA-256 digest (e.g.
    europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/feed-notifier@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef).
  EOT
  type        = string

  validation {
    condition     = can(regex("^[^@[:space:]]+/[^@[:space:]]+@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be a registry/repository reference pinned with @sha256: followed by 64 lowercase hexadecimal characters."
  }
}

variable "create_firestore" {
  description = <<-EOT
    Create the project's default Firestore Native database. Each GCP
    project can hold one default database, so set this to false if a
    database already exists in the project (managed elsewhere).
  EOT
  type        = bool
  default     = true
}

variable "smtp_from" {
  description = "From: header for outbound mail. May include a display name, e.g. CraftedSignal Threat Feed <noreply@craftedsignal.io>."
  type        = string
}

variable "site_origin" {
  description = <<-EOT
    Public origin allowed for CORS preflight on /subscribe etc.
    Set to https://feed.craftedsignal.io in prod.
  EOT
  type        = string
}

variable "public_invocation" {
  description = <<-EOT
    Allow unauthenticated invocation of Cloud Run. The /subscribe,
    /verify, and /unsubscribe endpoints have to be public; the /dispatch
    endpoint is bearer-token authed inside the application.
  EOT
  type        = bool
  default     = true
}

variable "min_instances" {
  description = "Cloud Run minimum instances (0 = scale to zero)."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "Cloud Run maximum instances."
  type        = number
  default     = 5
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

variable "log_level" {
  description = "App log level (debug / info / warn / error)."
  type        = string
  default     = "info"
}

variable "service_url" {
  description = <<-EOT
    Public URL the notifier uses in verification + unsubscribe email
    links. When `domain` is set this should be `https://<domain>`;
    otherwise leave empty on first apply, then set to the Cloud Run
    *.run.app URL after the first deploy and re-apply.
  EOT
  type        = string
  default     = ""
}

variable "domain" {
  description = <<-EOT
    Custom domain in front of the notifier (e.g. notify.craftedsignal.io).
    When set, the module creates a Global External HTTPS Load Balancer
    with a serverless NEG into Cloud Run, attaches a Cloud Armor WAF
    policy with adaptive L7 DDoS protection + reCAPTCHA-Enterprise bot
    scoring, and a managed SSL certificate. You still need to point an
    A record for the domain at the resulting global IP (output
    `feed_notifier_global_ip`). Leave empty to expose Cloud Run directly
    via its *.run.app URL with no Cloud Armor.
  EOT
  type        = string
  default     = ""
}

variable "recaptcha_score_threshold" {
  description = "Cloud Armor blocks requests with reCAPTCHA score below this (0.0–1.0)."
  type        = number
  default     = 0.5
}

variable "subscribe_rate_limit_rpm" {
  description = "Per-IP rate limit on /subscribe (requests/minute) at the Cloud Armor layer."
  type        = number
  default     = 10
}

variable "shared_security_policy_id" {
  description = "Optional existing Cloud Armor policy ID to attach instead of the module-owned policy."
  type        = string
  default     = ""
}

variable "ssl_policy_id" {
  description = "Optional Compute SSL policy ID for the public HTTPS proxy."
  type        = string
  default     = ""
}

variable "external_recaptcha_site_key" {
  description = "Optional existing reCAPTCHA action-token key name used by a shared policy."
  type        = string
  default     = ""
}

variable "retain_legacy_waf_policy" {
  description = "Keep the module-owned policy during the first shared-policy migration apply."
  type        = bool
  default     = false
}
