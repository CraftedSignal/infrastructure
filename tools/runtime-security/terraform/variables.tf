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

variable "region" {
  description = "Region containing the production cluster and first-party image repositories."
  type        = string
  default     = "europe-west1"
}
