variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region for the Cloud Function"
  type        = string
  default     = "europe-west1"
}

variable "environment" {
  description = "Environment name (prod, shared)"
  type        = string
}

variable "container_image" {
  description = "Artifact Registry image URI for the hardened ingestor container"
  type        = string
}

variable "slack_webhook_url" {
  description = "Slack webhook token for the write-only Monitoring notification channel"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "slack_webhook_token_revision" {
  description = "Non-secret revision string changed whenever the Slack webhook rotates."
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

variable "slack_channel" {
  description = "Slack channel to post to when using a bot token (e.g. #alerts)"
  type        = string
  default     = ""
}

variable "domain" {
  description = "Optional custom domain to front with Cloud Armor. If empty, the function URL is exposed directly."
  type        = string
  default     = ""
}

variable "rate_limit_per_minute" {
  description = "Per-IP rate limit for the ingest endpoint"
  type        = number
  default     = 60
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

variable "retain_legacy_waf_policy" {
  description = "Keep the module-owned policy during the first shared-policy migration apply."
  type        = bool
  default     = false
}

variable "max_instances" {
  description = "Maximum Cloud Function instances"
  type        = number
  default     = 100
}
