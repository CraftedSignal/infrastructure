mock_provider "google" {
  override_during = plan

  mock_resource "google_project" {
    defaults = {
      number = "589210153874"
    }
  }

  mock_resource "google_pubsub_topic" {
    defaults = {
      id = "projects/craftedsignal-prod/topics/secret-rotation-prod"
    }
  }
}

mock_provider "time" {
  override_during = plan

  mock_resource "time_static" {
    defaults = {
      rfc3339 = "2026-10-21T00:00:00Z"
    }
  }
}

variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"

  operator_access_cidrs      = ["198.51.100.10/32"]
  project_id                 = "craftedsignal-shared"
  org_id                     = "123456789"
  billing_account            = "ABCDEF-123456-ABCDEF"
  enable_billing_export_view = false
}

run "production_secret_containers_remain_managed" {
  command = plan
  plan_options {
    target = [
      google_secret_manager_secret.prod_slack_webhook,
      google_secret_manager_secret.prod_license_key,
    ]
  }

  assert {
    condition = (
      google_secret_manager_secret.prod_slack_webhook.secret_id == "slack-webhook-token" &&
      google_secret_manager_secret.prod_license_key.secret_id == "craftedsignal-license-key"
    )
    error_message = "Terraform must retain the production secret containers while external tooling owns their versions."
  }
}

run "retained_secret_containers_publish_actionable_rotation_events" {
  command = plan

  plan_options {
    target = [
      google_pubsub_topic.secret_rotation,
      google_pubsub_topic_iam_member.secret_manager_rotation_publisher,
      time_sleep.secret_rotation_publisher_propagation,
      google_pubsub_subscription.secret_rotation,
      google_pubsub_subscription_iam_member.secret_rotation_operator,
      google_secret_manager_secret.prod_slack_webhook,
      google_secret_manager_secret.prod_license_key,
    ]
  }


  assert {
    condition     = google_pubsub_topic.secret_rotation.name == "secret-rotation-prod"
    error_message = "Production secret rotations must use the dedicated rotation topic."
  }

  assert {
    condition     = google_pubsub_topic_iam_member.secret_manager_rotation_publisher.role == "roles/pubsub.publisher" && google_pubsub_topic_iam_member.secret_manager_rotation_publisher.member == "serviceAccount:service-589210153874@gcp-sa-secretmanager.iam.gserviceaccount.com"
    error_message = "Only the production Secret Manager service agent should publish rotation events."
  }

  assert {
    condition     = time_sleep.secret_rotation_publisher_propagation.create_duration == "30s"
    error_message = "Secret metadata updates must wait for the publisher grant to propagate."
  }

  assert {
    condition     = google_pubsub_subscription.secret_rotation.name == "secret-rotation-ops-prod" && google_pubsub_subscription.secret_rotation.filter == "attributes.eventType = \"SECRET_ROTATE\""
    error_message = "The operator subscription must deliver only SECRET_ROTATE events."
  }

  assert {
    condition     = google_pubsub_subscription.secret_rotation.message_retention_duration == "604800s" && google_pubsub_subscription.secret_rotation.expiration_policy[0].ttl == ""
    error_message = "Rotation events must be retained for seven days on a non-expiring subscription."
  }

  assert {
    condition     = google_pubsub_subscription_iam_member.secret_rotation_operator.role == "roles/pubsub.subscriber" && google_pubsub_subscription_iam_member.secret_rotation_operator.member == "user:operator@reserved.example"
    error_message = "The named production operator must be able to inspect and acknowledge rotation events."
  }

  assert {
    condition = alltrue([
      google_secret_manager_secret.prod_slack_webhook.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod",
      google_secret_manager_secret.prod_slack_webhook.rotation[0].rotation_period == "5184000s",
      google_secret_manager_secret.prod_slack_webhook.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z",
      google_secret_manager_secret.prod_license_key.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod",
      google_secret_manager_secret.prod_license_key.rotation[0].rotation_period == "5184000s",
      google_secret_manager_secret.prod_license_key.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z",
    ])
    error_message = "Every retained shared-owned secret must use the stable 60-day schedule."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
