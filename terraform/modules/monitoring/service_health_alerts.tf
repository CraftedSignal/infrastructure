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

      # Without these the notification says only "Log match condition fired
      # for Event with {event_id=...}". The last three build the link; they
      # are named apart from the resource labels they read.
      label_extractors = {
        title          = "EXTRACT(jsonPayload.title)"
        products       = "EXTRACT(jsonPayload.impactedProducts)"
        relevance      = "EXTRACT(jsonPayload.relevance)"
        state          = "EXTRACT(jsonPayload.state)"
        event_name     = "EXTRACT(resource.labels.event_id)"
        event_location = "EXTRACT(resource.labels.location)"
        project_number = "EXTRACT(resource.labels.resource_container)"
      }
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
    content   = <<-EOT
      ## $${log.extracted_label.title}

      - **Products:** $${log.extracted_label.products}
      - **Relevance to this project:** $${log.extracted_label.relevance}
      - **State:** $${log.extracted_label.state}
      - **Symptom, workaround and updates:** [the incident in Service Health](https://console.cloud.google.com/servicehealth/incidentDetails/projects%2F$${log.extracted_label.project_number}%2Flocations%2F$${log.extracted_label.event_location}%2Fevents%2F$${log.extracted_label.event_name}?project=$${log.extracted_label.project_number})

      Google reports an incident in one of its own services. Our systems did not raise this notice, and it is sent once per incident.

      Relevance: `IMPACTED` means Google has verified that this project is affected, `RELATED` that the incident is in a product and a location this project uses, `PARTIALLY_RELATED` that it is in a product this project uses and may not affect this project.

      Read the symptom behind the link and check whether our workloads do what it describes. If one of our own alerts opens while the incident is active, check it against the incident before debugging.
    EOT
  }

  depends_on = [google_project_service.service_health]
}