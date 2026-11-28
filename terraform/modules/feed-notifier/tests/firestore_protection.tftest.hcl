mock_provider "google" {
  override_during = plan
}

variables {
  project_id    = "craftedsignal-test"
  environment   = "prod"
  gmail_subject = "operator@example.com"
  image         = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  smtp_from     = "CraftedSignal <noreply@example.com>"
  site_origin   = "https://feed.example.com"
  domain        = "feed.example.com"
  ssl_policy_id = "projects/craftedsignal-test/global/sslPolicies/craftedsignal-modern"
}

run "firestore_is_protected" {
  command = plan

  assert {
    condition     = length(google_secret_manager_secret.dispatch_token.topics) == 0 && length(google_secret_manager_secret.dispatch_token.rotation) == 0
    error_message = "Module consumers must opt in before dispatch-token rotation is configured."
  }

  assert {
    condition     = google_firestore_database.default[0].deletion_policy == "ABANDON"
    error_message = "Terraform must abandon the Firestore database instead of deleting subscriber data."
  }

  assert {
    condition     = google_firestore_database.default[0].delete_protection_state == "DELETE_PROTECTION_ENABLED"
    error_message = "The Firestore API must reject accidental database deletion."
  }

  assert {
    condition     = google_firestore_database.default[0].point_in_time_recovery_enablement == "POINT_IN_TIME_RECOVERY_ENABLED"
    error_message = "Subscriber data must retain Firestore point-in-time recovery coverage."
  }

  assert {
    condition     = google_compute_target_https_proxy.notifier[0].ssl_policy == "projects/craftedsignal-test/global/sslPolicies/craftedsignal-modern"
    error_message = "The public notifier must require the shared production TLS policy."
  }
}

run "dispatch_token_uses_the_configured_rotation_channel" {
  command = plan

  variables {
    secret_rotation_topic     = "projects/craftedsignal-prod/topics/secret-rotation-prod"
    secret_rotation_next_time = "2026-12-20T00:00:00Z"
  }

  assert {
    condition = (
      google_secret_manager_secret.dispatch_token.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod" &&
      google_secret_manager_secret.dispatch_token.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z" &&
      google_secret_manager_secret.dispatch_token.rotation[0].rotation_period == "5184000s"
    )
    error_message = "The dispatch token must use the configured 60-day schedule."
  }
}
