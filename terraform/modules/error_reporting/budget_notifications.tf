# Reuse the existing ingestor and its Slack credential. The public encrypted
# report endpoint remains separate from the authenticated budget push handler.
variable "budget_notifications" {
  description = "Existing budget allowlist and its shared Terraform configurator. Null omits budget delivery from other module consumers."
  type = object({
    billing_account_id           = string
    budget_id                    = string
    configurator_service_account = string
    publisher_ready              = optional(bool, true)
  })
  default = null
  validation {
    condition = var.budget_notifications == null ? true : alltrue([
      can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.budget_notifications.billing_account_id)),
      can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.budget_notifications.budget_id)),
      can(regex("^[a-z0-9-]+@[a-z0-9-]+[.]iam[.]gserviceaccount[.]com$", var.budget_notifications.configurator_service_account)),
      var.domain != "",
    ])
    error_message = "Budget notifications require the existing billing account and budget UUID, a scoped configurator service account, and the ingestor's HTTPS domain."
  }
}

locals {
  budget_notifications_enabled = var.budget_notifications != null
  budget_audience              = local.budget_notifications_enabled ? "https://${var.domain}" : ""
  budget_subscription_name     = "projects/${var.project_id}/subscriptions/billing-budget-alerts-slack-${var.environment}"
  budget_environment = local.budget_notifications_enabled ? {
    BUDGET_PUBSUB_AUDIENCE        = local.budget_audience
    BUDGET_PUBSUB_SERVICE_ACCOUNT = google_service_account.budget_push[0].email
    BUDGET_PUBSUB_SUBSCRIPTION    = local.budget_subscription_name
    BUDGET_BILLING_ACCOUNT_ID     = var.budget_notifications.billing_account_id
    BUDGET_ID                     = var.budget_notifications.budget_id
  } : {}
}

resource "google_service_account" "budget_push" {
  count        = local.budget_notifications_enabled ? 1 : 0
  project      = var.project_id
  account_id   = "budget-alerts-push-${var.environment}"
  display_name = "Authenticated budget Slack delivery (${var.environment})"
}

resource "google_pubsub_topic" "budget_alerts" {
  count   = local.budget_notifications_enabled ? 1 : 0
  project = var.project_id
  name    = "billing-budget-alerts-${var.environment}"
  labels  = { environment = var.environment, purpose = "budget-slack-alerts" }
  message_storage_policy {
    allowed_persistence_regions = [var.region]
  }
}

resource "google_pubsub_topic_iam_member" "budget_publisher" {
  # Stage one retains all delivery resources while legacy DRS still blocks this
  # external binding. Enable the gate only after proving the binding is absent.
  count   = local.budget_notifications_enabled ? (var.budget_notifications.publisher_ready ? 1 : 0) : 0
  project = var.project_id
  topic   = google_pubsub_topic.budget_alerts[0].name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:billing-budget-alert@system.gserviceaccount.com"
}

# Budget API callers need topic IAM configuration even when its dedicated
# publisher is already declared. Scope this custom role to this one topic.
resource "google_project_iam_custom_role" "budget_topic_configurator" {
  count       = local.budget_notifications_enabled ? 1 : 0
  project     = var.project_id
  role_id     = "billingBudgetTopicConfig"
  title       = "Billing budget topic configuration"
  permissions = ["pubsub.topics.get", "pubsub.topics.getIamPolicy", "pubsub.topics.setIamPolicy"]
}

resource "google_pubsub_topic_iam_member" "budget_configurator" {
  count   = local.budget_notifications_enabled ? 1 : 0
  project = var.project_id
  topic   = google_pubsub_topic.budget_alerts[0].name
  role    = google_project_iam_custom_role.budget_topic_configurator[0].id
  member  = "serviceAccount:${var.budget_notifications.configurator_service_account}"
}

resource "google_cloud_run_v2_service_iam_member" "budget_push" {
  count    = local.budget_notifications_enabled ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.ingest.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.budget_push[0].email}"
}

resource "google_pubsub_subscription" "budget_slack" {
  count                      = local.budget_notifications_enabled ? 1 : 0
  project                    = var.project_id
  name                       = "billing-budget-alerts-slack-${var.environment}"
  topic                      = google_pubsub_topic.budget_alerts[0].id
  ack_deadline_seconds       = 30
  message_retention_duration = "604800s"
  expiration_policy { ttl = "" }
  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }
  push_config {
    push_endpoint = "${google_cloud_run_v2_service.ingest.uri}/budget-alerts"
    oidc_token {
      service_account_email = google_service_account.budget_push[0].email
      audience              = local.budget_audience
    }
  }
  depends_on = [
    google_cloud_run_v2_service_iam_member.budget_push,
    google_pubsub_topic_iam_member.budget_publisher,
  ]
}
