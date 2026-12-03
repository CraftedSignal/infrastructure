mock_provider "google" {
  override_during = plan
}

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-prod"
  slack_token          = "test-token"
  slack_token_revision = "1"
  notification_channels = [
    "projects/craftedsignal-test/notificationChannels/existing",
  ]
}

run "gke_notification_retention_is_opt_in" {
  command = plan

  assert {
    condition = (
      length(google_pubsub_subscription.gke_notifications) == 0 &&
      length(google_pubsub_subscription_iam_member.gke_notification_operator) == 0 &&
      length(google_monitoring_alert_policy.gke_upgrade_notification) == 0
    )
    error_message = "The module must not alert or create GKE notification retention without explicit configuration."
  }
}

run "gke_notification_payloads_are_retained_for_operator_review" {
  command = plan

  variables {
    gke_notification_topic_name        = "gke-notifications-prod"
    gke_notification_subscription_name = "gke-notifications-prod-ops"
    gke_notification_operator_member   = "user:operator@example.com"
  }

  assert {
    condition = (
      google_pubsub_subscription.gke_notifications[0].topic == "projects/craftedsignal-test/topics/gke-notifications-prod" &&
      google_pubsub_subscription.gke_notifications[0].ack_deadline_seconds == 60 &&
      google_pubsub_subscription.gke_notifications[0].message_retention_duration == "2678400s" &&
      google_pubsub_subscription.gke_notifications[0].retain_acked_messages &&
      google_pubsub_subscription.gke_notifications[0].expiration_policy[0].ttl == ""
    )
    error_message = "GKE notifications must be retained for 31 days on a non-expiring pull subscription."
  }

  assert {
    condition = (
      google_pubsub_subscription_iam_member.gke_notification_operator[0].subscription == "gke-notifications-prod-ops" &&
      google_pubsub_subscription_iam_member.gke_notification_operator[0].role == "roles/pubsub.subscriber" &&
      google_pubsub_subscription_iam_member.gke_notification_operator[0].member == "user:operator@example.com"
    )
    error_message = "The operator must receive only subscription-scoped subscriber access."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.gke_upgrade_notification[0].conditions[0].condition_matched_log[0].filter, "container.googleapis.com/notifications") &&
      strcontains(google_monitoring_alert_policy.gke_upgrade_notification[0].conditions[0].condition_matched_log[0].filter, "SecurityBulletinEvent") &&
      !strcontains(google_monitoring_alert_policy.gke_upgrade_notification[0].conditions[0].condition_matched_log[0].filter, "UpgradeAvailableEvent") &&
      google_monitoring_alert_policy.gke_upgrade_notification[0].alert_strategy[0].notification_rate_limit[0].period == "3600s"
    )
    error_message = "Routine GKE upgrade notifications must be retained without paging; only security bulletin payloads may trigger the alert."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.gke_upgrade_notification[0].documentation[0].content, "gke-notifications-prod-ops") &&
      !strcontains(google_monitoring_alert_policy.gke_upgrade_notification[0].documentation[0].content, "--auto-ack=false") &&
      strcontains(google_monitoring_alert_policy.gke_upgrade_notification[0].documentation[0].content, "acknowledge")
    )
    error_message = "The security bulletin alert must point operators to the retained payload and a valid explicit acknowledgement workflow."
  }
}
