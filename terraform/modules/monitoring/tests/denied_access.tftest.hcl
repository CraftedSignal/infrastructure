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

run "denied_audit_events_are_retained_and_alerted" {
  command = plan

  assert {
    condition = alltrue([
      strcontains(google_logging_project_exclusion.default_data_access.filter, "protoPayload.status.code=7"),
      strcontains(google_logging_project_sink.audit_logs.filter, "protoPayload.status.code=7"),
      strcontains(google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter, "protoPayload.status.code=7"),
      strcontains(google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter, "GKE Warden constraints violations"),
    ])
    error_message = "Denied audit records must be retained and monitored, including Warden and permission-denied responses."
  }
}

run "only_live_allowed_org_policy_dry_runs_are_excluded_from_alerts" {
  command = plan

  assert {
    condition = strcontains(
      google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter,
      "AND NOT (LOG_ID(\"cloudaudit.googleapis.com/policy\") AND protoPayload.metadata.\"@type\"=\"type.googleapis.com/google.cloud.audit.OrgPolicyDryRunAuditMetadata\" AND protoPayload.metadata.dryRunResult=\"DENIED\" AND protoPayload.metadata.liveResult=\"ALLOWED\")"
    )
    error_message = "The alert must exclude only org-policy dry runs whose live result is allowed."
  }

  assert {
    condition = alltrue([
      !strcontains(google_logging_project_exclusion.default_data_access.filter, "OrgPolicyDryRunAuditMetadata"),
      !strcontains(google_logging_project_sink.audit_logs.filter, "OrgPolicyDryRunAuditMetadata"),
    ])
    error_message = "Alert noise filtering must not change audit log retention."
  }
}

run "only_identity_less_registry_reads_are_excluded_from_alerts" {
  command = plan

  assert {
    condition = strcontains(
      google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter,
      "AND NOT (\n  LOG_ID(\"cloudaudit.googleapis.com/policy\")\n  AND protoPayload.serviceName=\"artifactregistry.googleapis.com\"\n  AND protoPayload.methodName=\"artifactregistry.googleapis.com/DockerRead\"\n  AND NOT protoPayload.authenticationInfo.principalEmail:*\n  AND NOT protoPayload.authenticationInfo.principalSubject:*\n)"
    )
    error_message = "The alert must exclude only perimeter-denied registry reads that carry neither a principal email nor a principal subject."
  }

  assert {
    condition = alltrue([
      !strcontains(google_logging_project_exclusion.default_data_access.filter, "DockerRead"),
      !strcontains(google_logging_project_sink.audit_logs.filter, "DockerRead"),
    ])
    error_message = "Alert noise filtering must not change audit log retention."
  }
}

run "only_the_managed_gmp_webhook_cleanup_denial_is_excluded_from_alerts" {
  command = plan

  assert {
    condition = strcontains(
      google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter,
      "AND NOT (\n  protoPayload.serviceName=\"k8s.io\"\n  AND protoPayload.methodName=\"io.k8s.admissionregistration.v1.validatingwebhookconfigurations.delete\"\n  AND protoPayload.authenticationInfo.principalEmail=\"system:serviceaccount:gke-gmp-system:operator\"\n  AND protoPayload.resourceName=\"admissionregistration.k8s.io/v1/validatingwebhookconfigurations/gmp-operator\"\n)"
    )
    error_message = "The alert must exclude only the managed GMP operator's denied cleanup of its obsolete webhook object."
  }

  assert {
    condition = alltrue([
      !strcontains(google_logging_project_exclusion.default_data_access.filter, "gmp-operator"),
      !strcontains(google_logging_project_sink.audit_logs.filter, "gmp-operator"),
    ])
    error_message = "Alert noise filtering must not change audit log retention."
  }
}

run "identity_less_feed_reads_and_listings_are_excluded_from_alerts" {
  command = plan

  variables {
    threat_feed_bundle_bucket = "craftedsignal-test-threat-feed-bundles"
  }

  assert {
    condition = strcontains(
      google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter,
      "AND NOT (\n  LOG_ID(\"cloudaudit.googleapis.com/policy\")\n  AND protoPayload.serviceName=\"storage.googleapis.com\"\n  AND (\n    (protoPayload.methodName=\"google.storage.objects.get\" AND protoPayload.metadata.resourceNames:\"projects/_/buckets/craftedsignal-test-threat-feed-bundles/objects/\")\n    OR (protoPayload.methodName=\"google.storage.objects.list\" AND protoPayload.metadata.resourceNames=\"projects/_/buckets/craftedsignal-test-threat-feed-bundles\")\n  )\n  AND NOT protoPayload.authenticationInfo.principalEmail:*\n  AND NOT protoPayload.authenticationInfo.principalSubject:*\n)"
    )
    error_message = "The alert must exclude only perimeter-denied reads of feed objects and listings of the feed bucket that carry neither a principal email nor a principal subject."
  }

  assert {
    condition = alltrue([
      !strcontains(google_logging_project_exclusion.default_data_access.filter, "google.storage.objects.get"),
      !strcontains(google_logging_project_sink.audit_logs.filter, "google.storage.objects.get"),
    ])
    error_message = "Alert noise filtering must not change audit log retention."
  }
}

run "without_a_feed_bucket_every_storage_denial_alerts" {
  command = plan

  assert {
    condition = !strcontains(
      google_monitoring_alert_policy.audit_access_denied.conditions[0].condition_matched_log[0].filter,
      "google.storage.objects.get"
    )
    error_message = "Without a feed bucket the alert must not exclude any storage denial."
  }
}
