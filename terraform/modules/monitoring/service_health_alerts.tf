resource "google_project_service" "service_health" {
  project            = var.project_id
  service            = "servicehealth.googleapis.com"
  disable_on_destroy = false
}

resource "google_monitoring_alert_policy" "service_health_new_incident" {
  project      = var.project_id
  display_name = "Relevant Google Cloud service-health incident (${var.environment})"
  severity     = "WARNING"
  combiner     = "OR"

  conditions {
    display_name = "New relevant Personalized Service Health incident"

    condition_matched_log {
      filter = <<-EOT
        resource.type="servicehealth.googleapis.com/Event"
        AND jsonPayload.category="INCIDENT"
        AND jsonPayload.relevance!="NOT_IMPACTED"
        AND jsonPayload.@type="type.googleapis.com/google.cloud.servicehealth.logging.v1.EventLog"
        AND labels."servicehealth.googleapis.com/new_event"=true
      EOT
    }
  }

  notification_channels = length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name]

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "86400s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "A new Personalized Service Health incident is relevant to this project. Review the impacted Google Cloud products, locations, and current updates in the Service Health dashboard; distinguish provider impact from application symptoms before taking action."
  }

  depends_on = [google_project_service.service_health]
}