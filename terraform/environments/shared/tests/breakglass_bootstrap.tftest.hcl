mock_provider "google" {
  override_during = plan
  mock_resource "google_access_context_manager_access_policy" {
    defaults = { name = "123456789" }
  }
  mock_resource "google_iam_workload_identity_pool" {
    defaults = { name = "projects/671785339580/locations/global/workloadIdentityPools/github-actions" }
  }
  mock_resource "google_logging_organization_sink" {
    defaults = { writer_identity = "serviceAccount:breakglass-writer@logging-test.iam.gserviceaccount.com" }
  }
  override_resource {
    target = google_service_account.terraform
    values = {
      email = "sa-terraform-shared@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-terraform-shared@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }
  override_resource {
    target = google_organization_iam_custom_role.breakglass_observer[0]
    values = { id = "organizations/123456789/roles/breakglassObserver" }
  }
  override_resource {
    target = google_project_iam_custom_role.breakglass_monitoring[0]
    values = { id = "projects/craftedsignal-shared/roles/breakglassMonitoringConfig" }
  }
  mock_resource "google_logging_project_bucket_config" {
    defaults = { name = "projects/craftedsignal-shared/locations/europe-west1/buckets/breakglass-audit" }
  }
  mock_resource "google_monitoring_notification_channel" {
    defaults = { name = "projects/craftedsignal-shared/notificationChannels/breakglass" }
  }
}
mock_provider "time" { override_during = plan }

variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"

  project_id                 = "craftedsignal-shared"
  org_id                     = "123456789"
  billing_account            = "ABCDEF-123456-ABCDEF"
  enable_billing_export_view = false
  operator_access_cidrs      = ["198.51.100.10/32"]
}

run "empty_window_adds_no_bootstrap_or_human_observer_access" {
  command = plan
  assert {
    condition     = length(google_organization_iam_member.breakglass_bootstrap) == 0 && length(google_organization_iam_member.breakglass_human_observer) == 0
    error_message = "Inactive defaults must not add human bootstrap or observer memberships."
  }
}

run "expired_window_retains_exact_refreshable_human_bootstrap" {
  command = plan
  variables {
    breakglass_bootstrap_expires_at = "2000-01-01T00:00:00Z"
  }
  assert {
    condition = length(google_organization_iam_member.breakglass_bootstrap) == 3 && alltrue([
      for grant in google_organization_iam_member.breakglass_bootstrap :
      grant.member == "user:operator@reserved.example" && grant.org_id == "123456789"
      ]) && toset([for grant in google_organization_iam_member.breakglass_bootstrap : grant.role]) == toset([
      "roles/iam.organizationRoleAdmin", "roles/logging.configWriter", "roles/iam.organizationRoleViewer"
    ])
    error_message = "Only the existing human gets the two maintenance roles and the temporary read-only recovery foundation."
  }
  assert {
    condition = alltrue([
      for grant in google_organization_iam_member.breakglass_bootstrap :
      length(grant.condition) == 1 && grant.condition[0].expression == "request.time < timestamp(\"2000-01-01T00:00:00Z\")"
      if contains(["roles/iam.organizationRoleAdmin", "roles/logging.configWriter"], grant.role)
    ]) && length(google_organization_iam_member.breakglass_bootstrap["roles/iam.organizationRoleViewer"].condition) == 0
    error_message = "Write permissions must expire absolutely, while the declared read-only foundation must survive expiry for refresh and renewal."
  }
  assert {
    condition     = length(google_organization_iam_member.breakglass) == 0 && length(google_monitoring_alert_policy.breakglass) == 0
    error_message = "Human bootstrap alone must not activate emergency recovery or monitoring."
  }
}

run "active_recovery_preserves_human_metadata_reads_after_bootstrap_cleanup" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "recovery-watch@example.net"
  }
  assert {
    condition = (length(google_organization_iam_member.breakglass_bootstrap) == 0 && length(google_organization_iam_member.breakglass_human_observer) == 1 &&
      google_organization_iam_member.breakglass_human_observer[0].member == "user:operator@reserved.example" &&
    google_organization_iam_member.breakglass_human_observer[0].role == "organizations/123456789/roles/breakglassObserver")
    error_message = "Clearing the bootstrap window must retain only the existing read-only observer for the normal human."
  }
  assert {
    condition = (google_organization_iam_member.breakglass_observer[0].member == "serviceAccount:sa-terraform-shared@craftedsignal-shared.iam.gserviceaccount.com" &&
      google_organization_iam_member.breakglass_observer[0].role == "organizations/123456789/roles/breakglassObserver" &&
    length(google_organization_iam_member.breakglass) == 4)
    error_message = "Human maintenance must not broaden CI or change the four emergency recovery roles."
  }
}

run "reject_bootstrap_window_more_than_one_hour_ahead" {
  command = plan
  variables {
    breakglass_bootstrap_expires_at = "2099-01-01T00:00:00Z"
  }
  expect_failures = [var.breakglass_bootstrap_expires_at]
}

run "reject_bootstrap_timestamp_injection" {
  command = plan
  variables {
    breakglass_bootstrap_expires_at = "2000-01-01T00:00:00Z\nTF_VAR_other=true"
  }
  expect_failures = [var.breakglass_bootstrap_expires_at]
}

run "reject_impossible_bootstrap_date" {
  command = plan
  variables {
    breakglass_bootstrap_expires_at = "2026-02-30T00:00:00Z"
  }
  expect_failures = [var.breakglass_bootstrap_expires_at]
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
