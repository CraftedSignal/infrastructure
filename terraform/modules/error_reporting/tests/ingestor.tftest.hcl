mock_provider "google" {
  override_during = plan
}

variables {
  project_id                   = "craftedsignal-test"
  environment                  = "prod"
  container_image              = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/error-reporting@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  ed25519_private_keys         = "test-key"
  slack_webhook_url            = "https://hooks.example.com/test"
  slack_webhook_token_revision = "1"
}

run "encrypted_ingestor_keeps_direct_slack_delivery" {
  command = plan

  assert {
    condition = toset([
      for setting in google_cloud_run_v2_service.ingest.template[0].containers[0].env : setting.name
    ]) == toset(["PROJECT_ID", "ENVIRONMENT", "ERROR_REPORTING_PRIVATE_KEYS", "SLACK_WEBHOOK_URL", "SLACK_CHANNEL"])
    error_message = "The ingestor must keep its direct notification configuration without an incident-publishing handoff."
  }

  assert {
    condition = alltrue([
      for setting in google_cloud_run_v2_service.ingest.template[0].containers[0].env :
      setting.name != "ERROR_REPORTING_PRIVATE_KEYS" || try(
        setting.value_source[0].secret_key_ref[0].secret == google_secret_manager_secret.private_keys.secret_id &&
        setting.value_source[0].secret_key_ref[0].version == "latest", false
      )
    ])
    error_message = "The ingestor must continue decrypting reports with the current private key secret."
  }

  assert {
    condition = alltrue([
      for setting in google_cloud_run_v2_service.ingest.template[0].containers[0].env :
      setting.name != "SLACK_WEBHOOK_URL" || try(
        setting.value_source[0].secret_key_ref[0].secret == google_secret_manager_secret.slack_webhook.secret_id &&
        setting.value_source[0].secret_key_ref[0].version == "latest", false
      )
    ])
    error_message = "The ingestor must continue posting directly with the current Slack credential."
  }

  assert {
    condition = (
      google_secret_manager_secret_iam_member.private_keys_access.role == "roles/secretmanager.secretAccessor" &&
      google_secret_manager_secret_iam_member.slack_webhook_access.role == "roles/secretmanager.secretAccessor" &&
      google_cloud_run_v2_service_iam_member.invoker.member == "allUsers"
    )
    error_message = "Encrypted clients must still reach the ingestor and its runtime must retain both secret grants."
  }

  assert {
    condition = alltrue([
      length(google_secret_manager_secret.private_keys.topics) == 0,
      length(google_secret_manager_secret.private_keys.rotation) == 0,
      length(google_secret_manager_secret.slack_webhook.topics) == 0,
      length(google_secret_manager_secret.slack_webhook.rotation) == 0,
    ])
    error_message = "Module consumers must opt in before secret rotation is configured."
  }
}

run "runtime_secrets_use_the_configured_rotation_channel" {
  command = plan

  variables {
    secret_rotation_topic     = "projects/craftedsignal-prod/topics/secret-rotation-prod"
    secret_rotation_next_time = "2026-12-20T00:00:00Z"
  }

  assert {
    condition = alltrue([
      google_secret_manager_secret.private_keys.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod",
      google_secret_manager_secret.private_keys.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z",
      google_secret_manager_secret.private_keys.rotation[0].rotation_period == "5184000s",
      google_secret_manager_secret.slack_webhook.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod",
      google_secret_manager_secret.slack_webhook.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z",
      google_secret_manager_secret.slack_webhook.rotation[0].rotation_period == "5184000s",
    ])
    error_message = "Both error-reporting secrets must use the configured 60-day schedule."
  }
}
