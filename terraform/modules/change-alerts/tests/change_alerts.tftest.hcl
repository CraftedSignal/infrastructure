mock_provider "google" {}

variables {
  project_id                     = "craftedsignal-test"
  environment                    = "test"
  notification_channels          = ["projects/craftedsignal-test/notificationChannels/standard"]
  critical_notification_channels = ["projects/craftedsignal-test/notificationChannels/standard", "projects/craftedsignal-test/notificationChannels/critical"]
}

# The policies this module replaced in the shared project were thresholds on a
# log metric. One change opened an incident that stayed open for up to seven
# days, hid every later change, and named neither the actor nor the resource.
run "every_change_raises_its_own_notification_that_names_actor_method_and_resource" {
  command = plan

  assert {
    condition = length(google_monitoring_alert_policy.change) == 10 && alltrue([
      for policy in google_monitoring_alert_policy.change :
      length(policy.conditions) == 1 &&
      length(policy.conditions[0].condition_matched_log) == 1 &&
      length(policy.conditions[0].condition_threshold) == 0 &&
      length(policy.conditions[0].condition_monitoring_query_language) == 0 &&
      length(policy.conditions[0].condition_prometheus_query_language) == 0 &&
      length(policy.conditions[0].condition_absent) == 0
    ])
    error_message = "A change alert must be one log match: a metric condition notifies once and then stays open over every later change."
  }

  assert {
    condition = alltrue([
      for policy in google_monitoring_alert_policy.change :
      toset(keys(policy.conditions[0].condition_matched_log[0].label_extractors)) == toset(["actor", "method", "resource"]) &&
      alltrue([for label in ["actor", "method", "resource"] : strcontains(policy.documentation[0].content, "$${log.extracted_label.${label}}")])
    ])
    error_message = "The notification must say who did what to which resource."
  }

  assert {
    condition = alltrue(flatten([
      for policy in google_monitoring_alert_policy.change : [
        for placeholder in regexall("\\$\\{([^}]+)\\}", policy.documentation[0].content) :
        contains([for label in keys(policy.conditions[0].condition_matched_log[0].label_extractors) : "log.extracted_label.${label}"], placeholder[0])
      ]
    ]))
    error_message = "A placeholder that is not an extracted label reaches the reader as literal text."
  }

  assert {
    condition = alltrue([
      for policy in google_monitoring_alert_policy.change :
      policy.alert_strategy[0].auto_close == "86400s" && policy.alert_strategy[0].notification_rate_limit[0].period == "300s"
    ])
    error_message = "A change incident closes after a day, and a burst of changes is rate-limited, not silenced."
  }
}

run "a_project_takes_only_the_alerts_it_names" {
  command = plan

  variables {
    alerts = ["custom_role_changes", "firewall_changes"]
  }

  assert {
    condition     = toset(keys(google_monitoring_alert_policy.change)) == toset(["custom_role_changes", "firewall_changes"])
    error_message = "Only the named change alerts may be created."
  }
}

run "a_misspelt_alert_key_is_refused" {
  command = plan

  variables {
    alerts = ["custom_role_change"]
  }

  expect_failures = [var.alerts]
}
