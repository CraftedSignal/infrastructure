variable "project_id" {
  description = "The project whose own Terraform or reviewed bootstrap owns these scanner roles."
  type        = string
}

variable "scanner_service_account_email" {
  description = "Existing dedicated scanner identity; this module does not create or administer identities."
  type        = string
}

variable "cluster" {
  description = "Optional production cluster metadata/connect scope. Shared inventory has no cluster grant."
  type        = object({ name = string, location = string, project_number = string })
  default     = null
  validation {
    condition     = var.cluster == null ? true : can(regex("^[0-9]{6,20}$", var.cluster.project_number))
    error_message = "cluster.project_number must contain only the numeric production project number."
  }
}
