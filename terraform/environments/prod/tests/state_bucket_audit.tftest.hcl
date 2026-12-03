mock_provider "google" {
  override_during = plan
  mock_data "google_project" {
    defaults = { org_id = "123456789012", number = "987654321098" }
  }
  mock_resource "google_logging_project_bucket_config" {
    defaults = { name = "projects/craftedsignal-prod/locations/europe-west1/buckets/terraform-state-audit" }
  }
  override_resource {
    target = google_service_account.cloudsql_backup_checker
    values = {
      email = "sa-cloudsql-backup-checker@craftedsignal-prod.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-prod/serviceAccounts/sa-cloudsql-backup-checker@craftedsignal-prod.iam.gserviceaccount.com"
    }
  }
  override_resource {
    target = google_project_iam_custom_role.cloudsql_backup_checker
    values = { id = "projects/craftedsignal-prod/roles/cloudsqlBackupChecker" }
  }
  override_resource {
    target = google_monitoring_notification_channel.incident_email
    values = { name = "projects/craftedsignal-prod/notificationChannels/incident-email" }
  }
}

mock_provider "random" {
  override_during = plan
}

mock_provider "kubernetes" {
  override_during = plan
}

mock_provider "kubernetes" {
  alias           = "runtime_security"
  override_during = plan
}

mock_provider "helm" {
  override_during = plan
}

mock_provider "helm" {
  alias           = "application"
  override_during = plan
}

mock_provider "cloudflare" {
  override_during = plan
}

mock_provider "time" {
  override_during = plan
}

override_module {
  target = module.security
  outputs = {
    terraform_service_account_email = "sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"
  }
}

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "test-token"
}

run "production_state_audit_is_locked_and_covers_access_and_changes" {
  command = plan

  override_module {
    target = module.monitoring
    outputs = {
      slack_notification_channel_id = "projects/craftedsignal-prod/notificationChannels/slack-prod"
    }
  }

  plan_options {
    target = [
      data.google_project_service.state_bucket_audit,
      google_logging_project_bucket_config.state_bucket_audit,
      google_logging_project_sink.state_bucket_audit,
      google_logging_metric.state_bucket_unexpected_access,
      google_logging_metric.state_bucket_security_changes,
      google_monitoring_alert_policy.state_bucket_unexpected_access,
      google_monitoring_alert_policy.state_bucket_security_changes,
    ]
  }

  assert {
    condition = alltrue([
      google_logging_project_bucket_config.state_bucket_audit.bucket_id == "terraform-state-audit",
      google_logging_project_bucket_config.state_bucket_audit.location == "europe-west1",
      google_logging_project_bucket_config.state_bucket_audit.retention_days == 365,
      google_logging_project_bucket_config.state_bucket_audit.locked,
      google_logging_project_sink.state_bucket_audit.unique_writer_identity,
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "craftedsignal-tfstate-prod-589210153874"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "cloudaudit.googleapis.com/data_access"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.buckets.setIamPolicy"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.setIamPermissions"),
      strcontains(google_logging_metric.state_bucket_unexpected_access.filter, "sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "monitoring.googleapis.com"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "serviceusage.googleapis.com"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "protoPayload.serviceData.policyDelta.auditConfigDeltas:*"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "protoPayload.metadata.policyDelta.auditConfigDeltas:*"),
      google_monitoring_alert_policy.state_bucket_unexpected_access.enabled,
      google_monitoring_alert_policy.state_bucket_security_changes.enabled,
      google_monitoring_alert_policy.state_bucket_unexpected_access.severity == "ERROR",
      google_monitoring_alert_policy.state_bucket_security_changes.severity == "WARNING",
      google_monitoring_notification_channel.incident_email.labels.email_address == "help@craftedsignal.io",
      toset(google_monitoring_alert_policy.state_bucket_unexpected_access.notification_channels) == toset(["projects/craftedsignal-prod/notificationChannels/slack-prod", "projects/craftedsignal-prod/notificationChannels/incident-email"]),
      toset(google_monitoring_alert_policy.state_bucket_security_changes.notification_channels) == toset(["projects/craftedsignal-prod/notificationChannels/slack-prod", "projects/craftedsignal-prod/notificationChannels/incident-email"]),
    ])
    error_message = "Production state access and audit configuration must be retained, locked, scoped, and alerted to the production channel."
  }

}

run "backup_checker_is_read_only_and_workflow_scoped" {
  command = plan

  plan_options {
    target = [
      google_service_account.cloudsql_backup_checker,
      google_project_iam_custom_role.cloudsql_backup_checker,
      google_project_iam_member.cloudsql_backup_checker,
      google_service_account_iam_member.cloudsql_backup_checker_workload_identity,
    ]
  }

  assert {
    condition = alltrue([
      google_service_account.cloudsql_backup_checker.account_id == "sa-cloudsql-backup-checker",
      toset(google_project_iam_custom_role.cloudsql_backup_checker.permissions) == toset([
        "cloudsql.backupRuns.list",
        "cloudsql.instances.get",
        "serviceusage.services.use",
        "logging.logEntries.create",
      ]),
      google_project_iam_member.cloudsql_backup_checker.member == "serviceAccount:sa-cloudsql-backup-checker@craftedsignal-prod.iam.gserviceaccount.com",
      strcontains(google_service_account_iam_member.cloudsql_backup_checker_workload_identity.member, "/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"),
      google_service_account_iam_member.cloudsql_backup_checker_workload_identity.role == "roles/iam.workloadIdentityUser",
    ])
    error_message = "Only the dedicated scheduled workflow may read backup metadata and publish check status logs."
  }
}
