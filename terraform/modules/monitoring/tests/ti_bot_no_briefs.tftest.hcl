mock_provider "google" {
  override_during = plan
}

variables {
  project_id            = "craftedsignal-test"
  region                = "europe-west1"
  storage_kms_key_id    = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment           = "prod"
  app_domain            = "app.example.com"
  slack_channel         = "#alerts-prod"
  slack_token           = "test-token"
  slack_token_revision  = "1"
  notification_channels = ["projects/craftedsignal-test/notificationChannels/existing"]
}

# The absence alert only works while its metric receives points. Threat Bot
# logs "segmented flush complete" for a segmented publication and "bundle
# flushed" for a single-bundle one; a filter that knows only one of them leaves
# the alert without data, and an alert without data never fires.
run "no_briefs_metric_counts_every_completed_publication" {
  command = plan

  assert {
    condition = (
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "resource.labels.namespace_name=\"ti-bot\"") &&
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "resource.labels.container_name=\"ti-bot\"") &&
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "jsonPayload.msg=\"segmented flush complete\"") &&
      strcontains(google_logging_metric.ti_bot_bundle_flush.filter, "jsonPayload.msg=\"bundle flushed\"")
    )
    error_message = "The publication metric must count both completion messages Threat Bot can log."
  }

  assert {
    condition = (
      google_logging_metric.ti_bot_bundle_flush.name == "ti_bot_bundle_flush_prod" &&
      strcontains(google_monitoring_alert_policy.ti_bot_no_briefs.conditions[0].condition_prometheus_query_language[0].query, "logging_googleapis_com:user_ti_bot_bundle_flush_prod{")
    )
    error_message = "The no-new-briefs alert must watch the publication metric for absence."
  }
}

# In December 2026 the bot was down for 38 hours. The outage incident closed by
# itself after 25 of them, because a metric-absence condition forgets a series
# that has been silent for a day, and each alert was one Slack message.
run "feed_outage_alerts_stay_open_and_repeat" {
  command = plan

  assert {
    condition = alltrue([
      for policy in [
        google_monitoring_alert_policy.ti_bot_unavailable,
        google_monitoring_alert_policy.ti_bot_no_briefs,
      ] : startswith(policy.conditions[0].condition_prometheus_query_language[0].query, "absent_over_time(")
    ])
    error_message = "An outage alert must query for absence, so that its incident stays open until the bot is back."
  }

  assert {
    condition = alltrue([
      for policy in [
        google_monitoring_alert_policy.ti_bot_unavailable,
        google_monitoring_alert_policy.ti_bot_no_briefs,
        ] : (
        policy.alert_strategy[0].notification_channel_strategy[0].renotify_interval == "14400s" &&
        toset(policy.alert_strategy[0].notification_channel_strategy[0].notification_channel_names) == toset(policy.notification_channels)
      )
    ])
    error_message = "An outage alert must repeat on every channel it notifies while the incident is open."
  }

  # The longest gap between publications of a running bot was 2.7 hours in the
  # 16 days before this threshold was chosen.
  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.ti_bot_no_briefs.conditions[0].condition_prometheus_query_language[0].query, "}[3h]) ") &&
      google_monitoring_alert_policy.ti_bot_no_briefs.conditions[0].condition_prometheus_query_language[0].duration == "3600s" &&
      strcontains(google_monitoring_alert_policy.ti_bot_no_briefs.display_name, "4h")
    )
    error_message = "Silence must be reported after 4 hours: 3 in the query, 1 more in its duration, and all 4 in the title."
  }

  assert {
    condition = endswith(
      google_monitoring_alert_policy.ti_bot_no_briefs.conditions[0].condition_prometheus_query_language[0].query,
      " unless on() ${google_monitoring_alert_policy.ti_bot_unavailable.conditions[0].condition_prometheus_query_language[0].query}"
    )
    error_message = "A stopped bot must raise one alert, not two."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.ti_bot_unavailable.documentation[0].content, "ti-bot-keeper") &&
      strcontains(google_monitoring_alert_policy.ti_bot_unavailable.documentation[0].content, "--replicas=1")
    )
    error_message = "A restart does nothing for a paused bot; the runbook must cover zero replicas."
  }
}
