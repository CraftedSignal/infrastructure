variable "scanner_service_account_email" {
  description = "Dedicated Google scanner service account; deployment identities must not receive this binding."
  type        = string

  validation {
    condition     = can(regex("^sa-runtime-security@[a-z][a-z0-9-]+\\.iam\\.gserviceaccount\\.com$", var.scanner_service_account_email))
    error_message = "Use only the dedicated sa-runtime-security Google service account."
  }
}
