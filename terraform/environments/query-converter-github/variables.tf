variable "report_endpoint" {
  type        = string
  default     = ""
  description = "Leave empty until the reporting service is deployed and verified; then copy GCP root frontend.REPORT_ENDPOINT."
  validation {
    condition     = var.report_endpoint == "" || can(regex("^https://[a-z0-9][a-z0-9.-]*/v1/reports$", var.report_endpoint))
    error_message = "Use the full HTTPS report endpoint or an empty string."
  }
}
variable "cloudflare_zone_id" {
  type        = string
  description = "The existing craftedsignal.io DNS zone. Credentials come from CLOUDFLARE_API_TOKEN."
}
variable "enforce_https" {
  type        = bool
  default     = true
  description = "Keep true after certificate issuance. Bootstrap with false only while GitHub provisions the custom-domain certificate."
}
variable "bot_site_key" {
  type        = string
  default     = ""
  description = "Public regular Enterprise SCORE key; copy GCP root frontend.BOT_SITE_KEY only after verification."
  validation {
    condition     = var.bot_site_key == "" || can(regex("^[A-Za-z0-9_-]{1,256}$", var.bot_site_key))
    error_message = "Use a public score site key or an empty string."
  }
}
