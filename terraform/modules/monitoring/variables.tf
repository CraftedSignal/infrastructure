# gcp-infrastructure/terraform/modules/monitoring/variables.tf
variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region for audit log storage"
  type        = string
}

variable "storage_kms_key_id" {
  description = "KMS key ID for encrypting audit log storage bucket"
  type        = string
}

variable "environment" {
  description = "Environment name (prod)"
  type        = string
}

variable "app_domain" {
  description = "Application domain for uptime checks"
  type        = string
}

variable "feed_notifier_service_name" {
  description = "Cloud Run service name for the public feed notifier. Empty disables its metric alerts."
  type        = string
  default     = ""
}

variable "feed_notifier_domain" {
  description = "Public feed-notifier host for an external uptime check. Empty disables the check."
  type        = string
  default     = ""
}

variable "enable_feed_notifier_uptime_check" {
  description = "Enable the public feed-notifier uptime check where VPC Service Controls permits its creation."
  type        = bool
  default     = false
}

variable "threat_feed_bundle_bucket" {
  description = "Bucket that holds the threat-feed objects. Its object links are public, so identity-less reads that the service perimeter stops do not alert. Empty keeps every such denial in the alert."
  type        = string
  default     = ""
}

variable "slack_channel" {
  description = "Slack channel name for alerts"
  type        = string
}

variable "slack_token" {
  description = "Slack bot OAuth token (xoxb-...)"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "slack_token_revision" {
  description = "Non-secret revision string changed whenever the Slack token rotates."
  type        = string
}

variable "cloudsql_max_connections" {
  description = "Maximum Cloud SQL connections (for alerting)"
  type        = number
  default     = 100
}

################################################################################
# NOTIFICATION CHANNELS
################################################################################

variable "notification_channels" {
  description = "List of notification channel IDs for alerts"
  type        = list(string)
  default     = []
}

variable "critical_notification_channels" {
  description = "Additional notification channels for selected critical reliability and security incidents."
  type        = list(string)
  default     = []
}

variable "secret_rotation_subscription_name" {
  description = "Pub/Sub subscription whose backlog represents due Secret Manager rotations. Empty disables the alert."
  type        = string
  default     = ""
}

variable "enable_vpc_sc_dry_run_monitoring" {
  description = "Create the VPC Service Controls dry-run violation log metric."
  type        = bool
  default     = false
}

variable "enable_vpc_sc_dry_run_alerting" {
  description = "Page on VPC Service Controls dry-run violations. Requires evidence collection to be enabled."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_vpc_sc_dry_run_alerting || var.enable_vpc_sc_dry_run_monitoring
    error_message = "enable_vpc_sc_dry_run_alerting requires enable_vpc_sc_dry_run_monitoring."
  }
}

################################################################################
# BUDGET CONFIGURATION
################################################################################

variable "billing_account_id" {
  description = "GCP billing account ID for budget alerts (empty string disables budgets)"
  type        = string
  default     = ""
}

variable "monthly_budget_amount" {
  description = "Monthly budget amount in specified currency"
  type        = number
  default     = 1000
}

variable "budget_currency" {
  description = "Currency code for budget (e.g., USD, EUR)"
  type        = string
  default     = "USD"
}

variable "budget_services" {
  description = "List of GCP service IDs to include in budget (null = all services)"
  type        = list(string)
  default     = null
}

variable "enable_gke_budget" {
  description = "Enable separate GKE-specific budget"
  type        = bool
  default     = false
}

variable "gke_budget_amount" {
  description = "Monthly GKE budget amount"
  type        = number
  default     = 500
}

variable "enable_cloudsql_budget" {
  description = "Enable separate Cloud SQL-specific budget"
  type        = bool
  default     = false
}

variable "cloudsql_budget_amount" {
  description = "Monthly Cloud SQL budget amount"
  type        = number
  default     = 300
}

################################################################################
# ALERT THRESHOLDS (CUSTOMIZABLE)
################################################################################

variable "error_count_5xx_threshold" {
  description = "5xx error count threshold (absolute count in 5-minute window)"
  type        = number
  default     = 10
}

variable "node_memory_threshold" {
  description = "Node memory utilization threshold (as decimal)"
  type        = number
  default     = 0.85
}

variable "cloudsql_disk_threshold" {
  description = "Cloud SQL disk utilization threshold (as decimal)"
  type        = number
  default     = 0.8
}

variable "temporal_schedule_latency_threshold_ms" {
  description = "Temporal schedule-to-start latency threshold in milliseconds"
  type        = number
  default     = 5000
}

variable "temporal_task_backlog_threshold" {
  description = "Temporal task queue backlog threshold (number of pending tasks)"
  type        = number
  default     = 1000
}

variable "auth_failure_threshold" {
  description = "Authentication failure count threshold (in 5-minute window)"
  type        = number
  default     = 10
}

variable "warning_burst_threshold" {
  description = "Structured application warning count threshold in a five-minute window."
  type        = number
  default     = 25
}

variable "cloudsql_slow_query_threshold" {
  description = "Cloud SQL slow query count threshold (in 5-minute window)"
  type        = number
  default     = 10
}

variable "cloudsql_lock_wait_threshold" {
  description = "Cloud SQL lock wait count threshold (in 5-minute window)"
  type        = number
  default     = 5
}

variable "go_goroutines_threshold" {
  description = "Go goroutine count threshold per pod"
  type        = number
  default     = 500
}

variable "cloudsql_disk_read_iops_threshold" {
  description = "Cloud SQL disk read IOPS threshold per minute"
  type        = number
  default     = 2000
}

################################################################################
# GKE NOTIFICATIONS
################################################################################

variable "gke_notification_topic_name" {
  description = "Pub/Sub topic name for retaining GKE upgrade and security notifications. Empty disables GKE notification handling."
  type        = string
  default     = ""
}

variable "gke_notification_subscription_name" {
  description = "Non-expiring pull subscription used to retain GKE notification payloads for operator review. Empty disables retention."
  type        = string
  default     = ""

  validation {
    condition     = var.gke_notification_subscription_name == "" || var.gke_notification_topic_name != ""
    error_message = "gke_notification_subscription_name requires gke_notification_topic_name."
  }
}

variable "gke_notification_operator_member" {
  description = "IAM member granted subscriber access only to the retained GKE notification subscription."
  type        = string
  default     = ""

  validation {
    condition     = var.gke_notification_operator_member == "" || var.gke_notification_subscription_name != ""
    error_message = "gke_notification_operator_member requires gke_notification_subscription_name."
  }
}
