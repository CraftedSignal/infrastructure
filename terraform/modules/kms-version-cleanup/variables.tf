# gcp-infrastructure/terraform/modules/kms-version-cleanup/variables.tf

variable "project_id" {
  description = "GCP project that holds the key ring"
  type        = string
}

variable "project_number" {
  description = "Number of the GCP project, which names its service agents"
  type        = string
}

variable "region" {
  description = "Region for the Cloud Run job and its schedule"
  type        = string
  default     = "europe-west1"
}

variable "key_ring_id" {
  description = "Key ring whose symmetric keys are cleaned up"
  type        = string
}

variable "image" {
  description = "Container image of tools/kms-version-cleanup, pinned by digest"
  type        = string
}

variable "min_retired_days" {
  description = "Days a version must have been replaced before it can be destroyed"
  type        = number
  default     = 30
}

variable "notification_channels" {
  description = "Monitoring notification channels for destruction and failure alerts"
  type        = list(string)
}
