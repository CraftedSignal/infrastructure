variable "project_id" {
  description = "GCP project containing the shared global security policy."
  type        = string
}

variable "environment" {
  description = "Environment suffix used by retained resources."
  type        = string
}

variable "app_domain" {
  description = "Application host protected by app-specific rules."
  type        = string
}

variable "feed_domain" {
  description = "Feed notifier host protected by notifier-specific rules."
  type        = string
}

variable "feed_site_origin" {
  description = "Static feed site origin allowed to use the notifier action-token key."
  type        = string
}

variable "reporting_domain" {
  description = "Error-reporting host protected by reporting-specific rules."
  type        = string
}

variable "downloads_domain" {
  description = "Download-gate host protected by downloads-specific rules."
  type        = string
}

variable "app_recaptcha_score_threshold" {
  type = number
}

variable "feed_recaptcha_score_threshold" {
  type = number
}

variable "app_waf_preview" {
  type    = bool
  default = true
}

variable "app_waf_enforced_priorities" {
  description = "Application WAF rule priorities promoted from preview while the remaining application groups stay observational."
  type        = set(number)
  default     = []

  validation {
    condition     = alltrue([for priority in var.app_waf_enforced_priorities : contains([3000, 3010, 3020], priority)])
    error_message = "app_waf_enforced_priorities may contain only application WAF priorities 3000, 3010, or 3020."
  }
}

variable "app_waf_exclude_all_parameter_values" {
  description = "Temporary: exclude every parsed parameter value (query string, form and JSON body) from the application WAF groups, in addition to the named security-content fields. Headers, cookies and the request URI stay inspected."
  type        = bool
  default     = false
}

variable "feed_waf_preview" {
  type    = bool
  default = false
}

variable "enable_endpoint_throttles" {
  description = "Enable the six endpoint throttles after their quota-safe priority migration. Temporarily set false for the first apply to remove legacy priorities; return to true for the second apply and leave true afterwards. Reporting and global throttles remain enabled in both stages."
  type        = bool
  default     = true
}

variable "app_login_rate_limit_count" {
  type = number
}

variable "app_auth_page_rate_limit_count" {
  description = "Per-IP requests per minute allowed across public application auth GET pages."
  type        = number
}

variable "app_signup_rate_limit_count" {
  type = number
}

variable "app_reset_rate_limit_count" {
  type = number
}

variable "app_global_rate_limit_count" {
  type = number
}

variable "feed_subscribe_rate_limit_count" {
  type = number
}

variable "reporting_rate_limit_count" {
  type = number
}

variable "downloads_login_rate_limit_count" {
  description = "Per-IP sign-in POSTs per minute allowed on the download gate."
  type        = number
}

variable "app_recaptcha_enforcement_preview" {
  description = "Run the app reCAPTCHA deny rule (1000) in preview so real scores can be observed before enforcing."
  type        = bool
}

variable "enable_downloads" {
  description = "Enable download-gate host and endpoint rules only when the service is configured."
  type        = bool
  default     = false
}

variable "static_site_domain" {
  description = "Optional static site host; only GET and HEAD are exposed at the edge."
  type        = string
  default     = ""
}
