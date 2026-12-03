variable "shared_project_id" {
  description = "Project hosting the dedicated scanner identity and first-party image repositories."
  type        = string
  default     = "craftedsignal-shared"
}

variable "infrastructure_rebuild_cutover_enabled" {
  description = "Temporarily authorize the replacement infrastructure repository ID under its canonical name."
  type        = bool
  default     = false
}

variable "prod_project_id" {
  description = "Production project whose deployed artifacts are inventoried."
  type        = string
  default     = "craftedsignal-prod"
}

variable "prod_project_number" {
  description = "Production project number, used alongside its ID in the exact cluster condition."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{6,20}$", var.prod_project_number))
    error_message = "prod_project_number must contain only the numeric production project number."
  }
}

variable "region" {
  description = "Region containing the production cluster and first-party image repositories."
  type        = string
  default     = "europe-west1"
}

variable "cluster_name" {
  description = "Only cluster that the scanner may obtain metadata for and connect to."
  type        = string
  default     = "craftedsignal-prod"
}
