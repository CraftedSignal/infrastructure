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

run "production_audit_objects_age_through_archive_then_expire" {
  command = plan

  assert {
    condition = (
      google_storage_bucket.audit_logs.retention_policy[0].is_locked &&
      google_storage_bucket.audit_logs.retention_policy[0].retention_period == "31536000" &&
      length([
        for rule in google_storage_bucket.audit_logs.lifecycle_rule : rule
        if one(rule.action).type == "SetStorageClass" &&
        one(rule.action).storage_class == "COLDLINE" &&
        one(rule.condition).age == 30 &&
        length(one(rule.condition).matches_storage_class) == 1 &&
        contains(one(rule.condition).matches_storage_class, "STANDARD")
      ]) == 1 &&
      length([
        for rule in google_storage_bucket.audit_logs.lifecycle_rule : rule
        if one(rule.action).type == "SetStorageClass" &&
        one(rule.action).storage_class == "ARCHIVE" &&
        one(rule.condition).age == 180 &&
        length(one(rule.condition).matches_storage_class) == 1 &&
        contains(one(rule.condition).matches_storage_class, "COLDLINE")
      ]) == 1 &&
      length([
        for rule in google_storage_bucket.audit_logs.lifecycle_rule : rule
        if one(rule.action).type == "Delete" && one(rule.condition).age == 365
      ]) == 1
    )
    error_message = "Production audit objects must remain locked for 365 days, move STANDARD to COLDLINE at day 30, move COLDLINE to ARCHIVE at day 180, and delete at day 365."
  }
}

run "nonproduction_audit_retention_remains_ninety_days" {
  command = plan

  variables {
    environment = "shared"
  }

  assert {
    condition = (
      !google_storage_bucket.audit_logs.retention_policy[0].is_locked &&
      google_storage_bucket.audit_logs.retention_policy[0].retention_period == "7776000" &&
      length([
        for rule in google_storage_bucket.audit_logs.lifecycle_rule : rule
        if one(rule.action).type == "SetStorageClass" &&
        one(rule.action).storage_class == "COLDLINE" &&
        one(rule.condition).age == 90 &&
        length(one(rule.condition).matches_storage_class) == 1 &&
        contains(one(rule.condition).matches_storage_class, "STANDARD")
      ]) == 1 &&
      length([
        for rule in google_storage_bucket.audit_logs.lifecycle_rule : rule
        if one(rule.action).type == "SetStorageClass" &&
        one(rule.action).storage_class == "ARCHIVE" &&
        one(rule.condition).age == 180 &&
        length(one(rule.condition).matches_storage_class) == 1 &&
        contains(one(rule.condition).matches_storage_class, "COLDLINE")
      ]) == 1 &&
      length([
        for rule in google_storage_bucket.audit_logs.lifecycle_rule : rule
        if one(rule.action).type == "Delete" && one(rule.condition).age == 90
      ]) == 1
    )
    error_message = "Non-production audit objects must retain the existing unlocked 90-day policy and lifecycle."
  }
}
