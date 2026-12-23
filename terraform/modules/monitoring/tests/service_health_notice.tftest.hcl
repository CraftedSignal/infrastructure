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
      (
        can(regex("^EXTRACT\\((jsonPayload\\.(title|impactedProducts|relevance|state|detailedState)|resource\\.labels\\.(event_id|location|resource_container))\\)$", extractor)) ||
        extractor == local.service_health_locations_extractor
      )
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
    error_message = "Naming the incident must not change when the notice is sent: once per new incident that is not marked NOT_IMPACTED. The location rule has its own run."
  }
}

# On 2026-12-23 a notice arrived for a Pub/Sub incident in us-west4, where
# nothing of ours runs: Google marks an incident PARTIALLY_RELATED by product
# alone. The ways a location rule can fail: the notice for a location we do not
# use still arrives; an incident without a named location, which is how a
# global one is logged, is dropped; an incident that lists one of our locations
# among others is dropped; an incident Google has matched to this project
# (IMPACTED, RELATED) is dropped by its location; the notice does not show the
# locations it was selected on; or an incident that lists every region makes
# the notification too long for Slack to deliver.
run "service_health_notice_skips_incidents_in_locations_we_do_not_use" {
  command = plan

  assert {
    condition = alltrue([
      for locations in [
        "['us-west4']",
        "['us-east1', 'us-east4']",
        "['asia-southeast1', 'me-central1', 'northamerica-northeast1']",
      ] :
      can(regex(local.service_health_named_location, locations)) && !can(regex(local.service_health_our_location, locations))
    ])
    error_message = "A partially related incident that names only locations outside Europe must not be sent."
  }

  assert {
    condition = alltrue([
      for locations in ["['']", "[]", ""] : !can(regex(local.service_health_named_location, locations))
    ])
    error_message = "An incident without a named location may be global: it must still be sent."
  }

  assert {
    condition = alltrue([
      for locations in [
        "['eu']",
        "['global']",
        "['europe-west1']",
        "['europe-west1-b']",
        "['asia-northeast1', 'asia-south1', 'europe-west1', 'us-central1']",
        "['africa-south1', 'global', 'non-regional', 'us-west4']",
      ] : can(regex(local.service_health_our_location, locations))
    ])
    error_message = "An incident that lists a European or global location, alone or among others, must still be sent."
  }

  assert {
    condition = alltrue([
      for clause in [
        "NOT jsonPayload.relevance=\"PARTIALLY_RELATED\"",
        "OR NOT jsonPayload.impactedLocations=~\"${local.service_health_named_location}\"",
        "OR jsonPayload.impactedLocations=~\"${local.service_health_our_location}\"",
      ] : strcontains(google_monitoring_alert_policy.service_health_new_incident.conditions[0].condition_matched_log[0].filter, clause)
    ])
    error_message = "Only a PARTIALLY_RELATED incident is judged by its location; IMPACTED and RELATED are always sent."
  }

  assert {
    condition = (
      google_monitoring_alert_policy.service_health_new_incident.conditions[0].condition_matched_log[0].label_extractors["locations"] == local.service_health_locations_extractor &&
      can(regex("^REGEXP_EXTRACT\\(jsonPayload\\.impactedLocations, \"\\^\\(\\.\\{0,[0-9]{1,3}\\}\\)\"\\)$", local.service_health_locations_extractor)) &&
      strcontains(google_monitoring_alert_policy.service_health_new_incident.documentation[0].content, "$${log.extracted_label.locations}")
    )
    error_message = "The notice must show the locations, cut to a length Slack still delivers."
  }
}
