mock_provider "google" { override_during = plan }

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-test"
  slack_token          = "test-token"
  slack_token_revision = "1"
}

# Google's notice about one of its own services reached the channel as "Log
# match condition fired for Event with {event_id=...}": it did not say which
# service or what was wrong. The ways the notice can fail its reader: it names
# nothing; it prints a placeholder that Monitoring cannot fill in; it reads a
# field the event does not carry, which leaves a blank; an extracted
# `timestamp` stops the policy from notifying at all; it carries more links
# than a notification may hold; or the rule for when it fires changes with it.
run "service_health_notice_names_the_incident" {
  command = plan

  assert {
    condition = alltrue([
      for placeholder in regexall("\\$\\{([^}]+)\\}", google_monitoring_alert_policy.service_health_new_incident.documentation[0].content) :
      contains([
        for label in keys(coalesce(google_monitoring_alert_policy.service_health_new_incident.conditions[0].condition_matched_log[0].label_extractors, {})) :
        "log.extracted_label.${label}"
      ], placeholder[0])
    ])
    error_message = "Every placeholder in the notice must be a label this condition extracts; anything else is printed as it stands or as null."
  }

  assert {
    condition = alltrue([
      for field in ["title", "impactedProducts", "relevance", "state"] : anytrue([
        for label, extractor in coalesce(google_monitoring_alert_policy.service_health_new_incident.conditions[0].condition_matched_log[0].label_extractors, {}) :
        extractor == "EXTRACT(jsonPayload.${field})" &&
        strcontains(google_monitoring_alert_policy.service_health_new_incident.documentation[0].content, "$${log.extracted_label.${label}}")
      ])
    ])
    error_message = "The notice must show what Google reports, for which products, how it relates to this project and whether it is still active."
  }

  assert {
    condition = alltrue([
      for label, extractor in coalesce(google_monitoring_alert_policy.service_health_new_incident.conditions[0].condition_matched_log[0].label_extractors, {}) :
      label != "timestamp" &&
      can(regex("^EXTRACT\\((jsonPayload\\.(title|impactedProducts|relevance|state|detailedState)|resource\\.labels\\.(event_id|location|resource_container))\\)$", extractor))
    ])
    error_message = "Extract only fields that every service-health event carries, and never `timestamp`: a policy that extracts it does not notify."
  }

  assert {
    condition = (
      length(regexall("\\]\\(https://", google_monitoring_alert_policy.service_health_new_incident.documentation[0].content)) == 1 &&
      strcontains(google_monitoring_alert_policy.service_health_new_incident.documentation[0].content, "](https://console.cloud.google.com/servicehealth/incidentDetails/projects%2F$${log.extracted_label.")
    )
    error_message = "The notice must link to the incident itself, and a notification holds at most three links."
  }

  assert {
    condition = (
      length(google_monitoring_alert_policy.service_health_new_incident.conditions) == 1 &&
      alltrue([
        for clause in [
          "resource.type=\"servicehealth.googleapis.com/Event\"",
          "jsonPayload.category=\"INCIDENT\"",
          "jsonPayload.relevance!=\"NOT_IMPACTED\"",
          "labels.\"servicehealth.googleapis.com/new_event\"=true",
        ] : strcontains(google_monitoring_alert_policy.service_health_new_incident.conditions[0].condition_matched_log[0].filter, clause)
      ]) &&
      google_monitoring_alert_policy.service_health_new_incident.alert_strategy[0].notification_rate_limit[0].period == "300s" &&
      google_monitoring_alert_policy.service_health_new_incident.alert_strategy[0].auto_close == "86400s"
    )
    error_message = "Naming the incident must not change when the notice is sent: once per new incident that is not marked NOT_IMPACTED."
  }
}
