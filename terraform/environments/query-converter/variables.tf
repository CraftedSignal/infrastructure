variable "project_id" {
  type        = string
  description = "Dedicated reporting project; do not use the application prod/shared project."
  default     = "craftedsignal-query-converter"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id)) && !contains(["craftedsignal-prod", "craftedsignal-shared"], var.project_id)
    error_message = "Use a dedicated valid Google Cloud project ID."
  }
}
variable "org_id" {
  type        = string
  description = "Organization in which Terraform creates the dedicated project."
}
variable "billing_account" {
  type        = string
  description = "Billing account for the dedicated reporting project."
}
variable "region" {
  type    = string
  default = "europe-west1"
}
variable "report_domain" {
  type    = string
  default = "query-reports.craftedsignal.io"
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]*\\.[a-z]{2,}$", var.report_domain))
    error_message = "The reporting hostname must be a lowercase DNS hostname."
  }
}
variable "frontend_custom_domain" {
  type        = string
  default     = ""
  description = "Optional second allowed browser hostname; requires a separate reviewed DNS/Pages domain rollout."
  validation {
    condition     = var.frontend_custom_domain == "" || can(regex("^[a-z0-9][a-z0-9.-]*\\.[a-z]{2,}$", var.frontend_custom_domain))
    error_message = "Use a lowercase hostname without scheme, path, port or wildcard."
  }
}
variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone containing report_domain; credentials come from CLOUDFLARE_API_TOKEN."
}
variable "container_image" {
  type        = string
  default     = ""
  description = "Empty bootstraps repo, project, registry and private logs only. Set an Artifact Registry sha256 digest to enable the service and paid edge. Terraform owns this pin."
  validation {
    condition     = var.container_image == "" || can(regex("^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/query-converter-reports/collector@sha256:[0-9a-f]{64}$", var.container_image))
    error_message = "Use an immutable Artifact Registry collector image digest, never a tag."
  }
}
variable "report_readers" {
  type        = set(string)
  default     = []
  description = "Explicit user/group/serviceAccount IAM members allowed to view private report logs. No public grants."
  validation {
    condition     = alltrue([for member in var.report_readers : can(regex("^(user|group|serviceAccount):[^ ]+@[^ ]+$", member))])
    error_message = "Report viewers must be explicit identities."
  }
}
