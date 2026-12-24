variable "project_id" {
  description = "Project whose audited changes are watched."
  type        = string
}

variable "environment" {
  description = "Environment name shown in the alert names and notifications."
  type        = string
}

variable "notification_channels" {
  description = "Channels that receive every change alert."
  type        = list(string)
}

variable "critical_notification_channels" {
  description = "Complete channel list for the changes marked critical."
  type        = list(string)
}

variable "alerts" {
  description = "Keys of the change alerts to create. Null creates all of them."
  type        = set(string)
  default     = null

  validation {
    condition     = length(setsubtract(coalesce(var.alerts, toset([])), keys(local.alerts))) == 0
    error_message = "Every key must name a change alert that this module defines."
  }
}
