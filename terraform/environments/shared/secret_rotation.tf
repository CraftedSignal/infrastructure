# Retain the existing time anchor and event channel while withdrawing manual-only
# schedules. Future scheduling requires an automated issuer/consumer rotator.
resource "time_static" "secret_rotation" {}

resource "google_pubsub_topic" "secret_rotation" {
  project = google_project.prod.project_id
  name    = "secret-rotation-prod"

  depends_on = [google_project_service.prod["pubsub.googleapis.com"]]
}

resource "google_pubsub_topic_iam_member" "secret_manager_rotation_publisher" {
  project = google_project.prod.project_id
  topic   = google_pubsub_topic.secret_rotation.name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:service-${google_project.prod.number}@gcp-sa-secretmanager.iam.gserviceaccount.com"
}

resource "time_sleep" "secret_rotation_publisher_propagation" {
  create_duration = "30s"

  depends_on = [google_pubsub_topic_iam_member.secret_manager_rotation_publisher]
}

resource "google_pubsub_subscription" "secret_rotation" {
  project = google_project.prod.project_id
  name    = "secret-rotation-ops-prod"
  topic   = google_pubsub_topic.secret_rotation.id

  ack_deadline_seconds       = 60
  message_retention_duration = "604800s"
  retain_acked_messages      = false
  filter                     = "attributes.eventType = \"SECRET_ROTATE\""

  expiration_policy {
    ttl = ""
  }
}

resource "google_pubsub_subscription_iam_member" "secret_rotation_operator" {
  project      = google_project.prod.project_id
  subscription = google_pubsub_subscription.secret_rotation.name
  role         = "roles/pubsub.subscriber"
  member       = "user:${var.human_operator_email}"
}
