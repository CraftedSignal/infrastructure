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
  validation {
    condition     = var.region == "europe-west1"
    error_message = "This deployment uses the native domain-mapping-supported europe-west1 region."
  }
}
variable "report_domain" {
  type    = string
  default = "query-reports.craftedsignal.io"
  validation {
    condition     = var.report_domain == "query-reports.craftedsignal.io"
    error_message = "The reporting hostname must be a lowercase DNS hostname."
  }
}
variable "container_image" {
  type        = string
  default     = ""
  description = "Empty bootstraps project, registry, private report objects and metadata logs. Set an Artifact Registry sha256 digest to enable direct Cloud Run and native domain mapping. Terraform owns this pin."
  validation {
    condition     = var.container_image == "" || can(regex("^[a-z0-9-]+-docker\\.pkg\\.dev/[a-z0-9-]+/query-converter-reports/collector@sha256:[0-9a-f]{64}$", var.container_image))
    error_message = "Use an immutable Artifact Registry collector image digest, never a tag."
  }
}
variable "report_readers" {
  type        = set(string)
  default     = []
  description = "Explicit user/group/serviceAccount IAM members allowed to view private report objects and metadata logs. No public grants."
  validation {
    condition = (
      alltrue([for member in var.report_readers : can(regex("^(user|group|serviceAccount):[^ ]+@[^ ]+$", member))]) &&
      !contains(var.report_readers, "serviceAccount:query-converter-reports@${var.project_id}.iam.gserviceaccount.com")
    )
    error_message = "Report viewers must be explicit identities and cannot include the create-only collector."
  }
}
