variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
}

mock_provider "google" {
  override_during = plan
  mock_resource "google_monitoring_notification_channel" {
    defaults = { name = "projects/craftedsignal-shared-test/notificationChannels/billing-alerts" }
  }
  override_resource {
    target = google_project_iam_custom_role.state_bucket_audit_config
    values = { id = "projects/craftedsignal-shared-test/roles/terraformStateBucketAuditConfig" }
  }
}

run "state_bucket_logs_and_alerts_cover_data_and_iam" {
  command = plan

  variables {
    operator_access_cidrs = ["198.51.100.10/32"]
    project_id            = "craftedsignal-shared-test"
    prod_project_id       = "craftedsignal-prod-test"
    org_id                = "123456789012"
    billing_account       = "000000-000000-000000"
  }

  plan_options {
    target = [
      google_project_iam_custom_role.state_bucket_audit_config,
      google_project_iam_member.state_bucket_audit_config,
      google_logging_project_bucket_config.state_bucket_audit,
      google_logging_project_sink.state_bucket_audit,
      google_logging_metric.state_bucket_non_terraform_access,
      google_logging_metric.state_bucket_security_changes,
      google_monitoring_alert_policy.state_bucket_non_terraform_access,
      google_monitoring_alert_policy.state_bucket_security_changes,
    ]
  }

  assert {
    condition = alltrue([
      google_logging_project_bucket_config.state_bucket_audit.bucket_id == "terraform-state-audit",
      google_logging_project_bucket_config.state_bucket_audit.retention_days == 365,
      google_logging_project_bucket_config.state_bucket_audit.locked,
      google_logging_project_sink.state_bucket_audit.unique_writer_identity,
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "cloudaudit.googleapis.com/data_access"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.buckets.create"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.buckets.update"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.buckets.delete"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.buckets.setIamPolicy"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "storage.setIamPermissions"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "protoPayload.methodName=\"SetIamPolicy\""),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "logging.googleapis.com"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "monitoring.googleapis.com"),
    ])
    error_message = "The retained audit sink must capture data access and bucket and project IAM changes."
  }

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.state_bucket_non_terraform_access.filter, "sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com"),
      strcontains(google_logging_metric.state_bucket_non_terraform_access.filter, "sa-terraform-prod@craftedsignal-prod-test.iam.gserviceaccount.com"),
      strcontains(google_logging_metric.state_bucket_non_terraform_access.filter, "craftedsignal-tfstate-prod-589210153874"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "role=~\"^roles/storage[.].*\""),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "roles/terraformProdStateObjects"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "roles/terraformStateList"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "storage.buckets.setIamPolicy"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "storage.setIamPermissions"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "craftedsignal-prod-test"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "serviceusage.googleapis.com"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "protoPayload.serviceData.policyDelta.auditConfigDeltas:*"),
      strcontains(google_logging_metric.state_bucket_security_changes.filter, "protoPayload.metadata.policyDelta.auditConfigDeltas:*"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "protoPayload.serviceData.policyDelta.auditConfigDeltas:*"),
      strcontains(google_logging_project_sink.state_bucket_audit.filter, "protoPayload.metadata.policyDelta.auditConfigDeltas:*"),
    ])
    error_message = "The alert metrics must filter expected service accounts and IAM policy events."
  }

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.state_bucket_non_terraform_access.filter, "AND NOT protoPayload.methodName=\"storage.buckets.get\""),
      !strcontains(google_logging_project_sink.state_bucket_audit.filter, "AND NOT protoPayload.methodName=\"storage.buckets.get\""),
    ])
    error_message = "Bucket metadata reads must not page, and their audit records must remain in the sink."
  }

  assert {
    condition = alltrue([
      google_monitoring_alert_policy.state_bucket_non_terraform_access.enabled,
      google_monitoring_alert_policy.state_bucket_security_changes.enabled,
      google_monitoring_alert_policy.state_bucket_non_terraform_access.severity == "ERROR",
      google_monitoring_alert_policy.state_bucket_security_changes.severity == "WARNING",
      toset(google_monitoring_alert_policy.state_bucket_non_terraform_access.notification_channels) == toset([data.google_monitoring_notification_channel.shared_alerts.name]),
      toset(google_monitoring_alert_policy.state_bucket_security_changes.notification_channels) == toset([data.google_monitoring_notification_channel.shared_alerts.name]),
    ])
    error_message = "Both state bucket alerts must be enabled and notify the native shared Slack channel."
  }

  assert {
    condition = alltrue([
      contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.sinks.create"),
      contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "monitoring.alertPolicies.create"),
      !contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.sinks.update"),
      !contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.sinks.delete"),
      contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.logMetrics.update"),
      contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "monitoring.alertPolicies.update"),
      contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.notificationRules.create"),
      contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.notificationRules.delete"),
      !contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.logs.delete"),
      !contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "logging.buckets.delete"),
      !contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "monitoring.alertPolicies.delete"),
      !contains(google_project_iam_custom_role.state_bucket_audit_config.permissions, "storage.buckets.setIamPolicy"),
    ])
    error_message = "Managed log-alert updates require internal notification-rule replacement while sink, log, bucket and alert deletion and bucket IAM remain prohibited."
  }
}

run "organization_sink_writer_receives_only_bucket_writer" {
  command = plan

  variables {
    operator_access_cidrs                         = ["198.51.100.10/32"]
    project_id                                    = "craftedsignal-shared-test"
    prod_project_id                               = "craftedsignal-prod-test"
    org_id                                        = "123456789012"
    billing_account                               = "000000-000000-000000"
    state_audit_organization_sink_writer_identity = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
  }

  plan_options {
    target = [google_project_iam_member.state_bucket_org_sink_writer]
  }

  assert {
    condition = alltrue([
      google_project_iam_member.state_bucket_org_sink_writer[var.state_audit_organization_sink_writer_identity].project == var.project_id,
      google_project_iam_member.state_bucket_org_sink_writer[var.state_audit_organization_sink_writer_identity].role == "roles/logging.bucketWriter",
      google_project_iam_member.state_bucket_org_sink_writer[var.state_audit_organization_sink_writer_identity].member == var.state_audit_organization_sink_writer_identity,
    ])
    error_message = "The organization sink writer must receive only Logging bucket-writer access in the shared audit project."
  }
}

run "migrated_legacy_state_bucket_flags_all_data_access" {
  command = plan

  variables {
    operator_access_cidrs   = ["198.51.100.10/32"]
    project_id              = "craftedsignal-shared-test"
    prod_project_id         = "craftedsignal-prod-test"
    org_id                  = "123456789012"
    billing_account         = "000000-000000-000000"
    state_backends_migrated = true
  }

  plan_options {
    target = [google_logging_metric.state_bucket_non_terraform_access]
  }

  assert {
    condition = alltrue([
      length(local.terraform_state_bucket_principals["craftedsignal-tfstate"]) == 0,
      strcontains(local.terraform_state_non_terraform_access_metric_filter, "resource.labels.bucket_name = \"craftedsignal-tfstate\""),
    ])
    error_message = "After both migrations, any further data access to the legacy bucket must trigger the unexpected-principal alert."
  }
}

run "after_shared_migration_only_production_is_expected_on_legacy_bucket" {
  command = plan

  variables {
    operator_access_cidrs         = ["198.51.100.10/32"]
    project_id                    = "craftedsignal-shared-test"
    prod_project_id               = "craftedsignal-prod-test"
    org_id                        = "123456789012"
    billing_account               = "000000-000000-000000"
    shared_state_backend_migrated = true
  }

  plan_options {
    target = [google_logging_metric.state_bucket_non_terraform_access]
  }

  assert {
    condition = alltrue([
      local.terraform_state_bucket_principals["craftedsignal-tfstate"] == toset(["sa-terraform-prod@craftedsignal-prod-test.iam.gserviceaccount.com"]),
      strcontains(local.terraform_state_non_terraform_access_metric_filter, "sa-terraform-prod@craftedsignal-prod-test.iam.gserviceaccount.com"),
      strcontains(local.terraform_state_non_terraform_access_metric_filter, "NOT"),
    ])
    error_message = "Once shared state moves, access to the old bucket by the shared identity must alert while production migration is pending."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
