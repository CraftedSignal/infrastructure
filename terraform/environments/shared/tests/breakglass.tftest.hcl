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

run "unprovisioned_accounts_leave_reviewed_perimeter_unchanged" {
  command = plan
  plan_options {
    target = [google_access_context_manager_service_perimeter.craftedsignal]
  }
  assert {
    condition = length({
      for title, rule in local.vpcsc_ingress_rules : title => rule
      if title != "state-audit-org-sink-writer" || var.state_audit_organization_sink_writer_identity != ""
    }) == 32 # 27 retained paths, four feed build/release paths and the get-only catalog reader.
    error_message = "No breakglass inputs must preserve the reviewed ingress paths."
  }
  assert {
    condition = toset(local.vpcsc_ingress_rules["terraform-shared"].operations["logging.googleapis.com"]) == toset([
      "ConfigServiceV2.CreateBucketAsync", "ConfigServiceV2.GetBucket",
      "ConfigServiceV2.ListBuckets", "ConfigServiceV2.ListSinks", "ConfigServiceV2.CreateSink", "ConfigServiceV2.GetSink",
      "MetricsServiceV2.ListLogMetrics", "MetricsServiceV2.CreateLogMetric", "MetricsServiceV2.GetLogMetric",
      "Operations.GetOperation",
    ])
    error_message = "The shared runner must not get Logging update/delete permissions or Logging wildcards."
  }
}

run "dedicated_human_and_sink_writer_have_distinct_scoped_ingress" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  plan_options {
    target = [google_access_context_manager_service_perimeter.craftedsignal]
  }
  assert {
    condition = length({
      for title, rule in local.vpcsc_ingress_rules : title => rule
      if title != "state-audit-org-sink-writer" || var.state_audit_organization_sink_writer_identity != ""
    }) == 34 # The same five feed paths plus the two recovery paths.
    error_message = "Active recovery must add exactly one human path and one sink-writer path."
  }
  assert {
    condition = alltrue([
      toset(local.vpcsc_ingress_rules["breakglass-humans"].identities) == toset(["user:breakglass-one@craftedsignal.io"]),
      local.vpcsc_ingress_rules["breakglass-humans"].source == "*",
      toset(local.vpcsc_ingress_rules["breakglass-humans"].resources) == toset(["projects/589210153874", "projects/671785339580"]),
      toset(keys(local.vpcsc_ingress_rules["breakglass-humans"].operations)) == toset([
        "aiplatform.googleapis.com", "artifactregistry.googleapis.com", "cloudkms.googleapis.com", "container.googleapis.com",
        "iamcredentials.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com", "pubsub.googleapis.com",
        "secretmanager.googleapis.com", "sqladmin.googleapis.com", "storage.googleapis.com",
      ])
    ])
    error_message = "Emergency ingress must use exact humans independent of source, only two projects and eleven named services."
  }
  assert {
    condition = alltrue([
      toset(local.vpcsc_ingress_rules["breakglass-log-writer"].identities) == toset(["serviceAccount:breakglass-writer@logging-test.iam.gserviceaccount.com"]),
      local.vpcsc_ingress_rules["breakglass-log-writer"].source == "*",
      toset(local.vpcsc_ingress_rules["breakglass-log-writer"].resources) == toset(["projects/671785339580"]),
      toset(keys(local.vpcsc_ingress_rules["breakglass-log-writer"].operations)) == toset(["logging.googleapis.com"]),
      toset(local.vpcsc_ingress_rules["breakglass-log-writer"].operations["logging.googleapis.com"]) == toset(["LoggingServiceV2.WriteLogEntries"]),
    ])
    error_message = "The organization sink writer must reach only shared Logging, never the broader human recovery path."
  }
  assert {
    condition = anytrue([
      toset(local.vpcsc_ingress_rules["terraform-shared"].identities) == toset(["serviceAccount:sa-terraform-shared@craftedsignal-shared.iam.gserviceaccount.com"]) &&
      toset(local.vpcsc_ingress_rules["terraform-shared"].resources) == toset(["projects/671785339580"]) &&
      toset(local.vpcsc_ingress_rules["terraform-shared"].operations["logging.googleapis.com"]) == toset([
        "ConfigServiceV2.GetBucket", "ConfigServiceV2.CreateBucketAsync",
        "ConfigServiceV2.GetSink", "ConfigServiceV2.CreateSink",
        "ConfigServiceV2.ListBuckets", "ConfigServiceV2.ListSinks",
        "MetricsServiceV2.ListLogMetrics", "MetricsServiceV2.CreateLogMetric", "MetricsServiceV2.GetLogMetric",
        "Operations.GetOperation",
      ])
    ])
    error_message = "Active CI gets exactly the Logging methods used by the pinned provider, only in shared; no sink writes or service wildcard."
  }
}

run "inactive_preparation_creates_no_resources_or_authority" {
  command = plan
  variables {
    breakglass_alert_email = "security-alerts@example.net"
  }
  assert {
    condition = (sum([
      length(google_organization_iam_member.breakglass),
      length(google_organization_iam_custom_role.breakglass_observer),
      length(google_organization_iam_member.breakglass_observer),
      length(google_organization_iam_member.breakglass_human_observer),
      length(google_organization_iam_member.breakglass_bootstrap),
      length(google_project_iam_custom_role.breakglass_monitoring),
      length(google_project_iam_member.breakglass_monitoring),
      length(google_logging_project_bucket_config.breakglass),
      length(google_logging_organization_sink.breakglass),
      length(google_project_iam_member.breakglass_sink_writer),
      length(google_logging_metric.breakglass),
      length(google_monitoring_notification_channel.breakglass),
      length(google_monitoring_alert_policy.breakglass),
      ]) == 0
    )
    error_message = "Empty emergency identities must create no API enablement, role, binding, sink, bucket, metric, alert or channel."
  }
  assert {
    condition = (local.breakglass_audit_filter == null
    )
    error_message = "Inactive preparation must not construct an empty or match-all audit filter."
  }
}

run "audit_bucket_has_an_explicit_terraform_deletion_guard" {
  command = plan
  assert {
    # Lifecycle metadata is not exposed as a planned resource attribute.
    # Keep this source guard scoped to the bucket, so the IAM guard cannot
    # accidentally satisfy it while audit storage remains deletable.
    condition     = can(regex("(?s)resource\\s+\"google_logging_project_bucket_config\"\\s+\"breakglass\"\\s*\\{[^}]*lifecycle\\s*\\{\\s*prevent_destroy\\s*=\\s*true", file("${path.module}/breakglass.tf")))
    error_message = "The dedicated audit bucket must prevent Terraform destruction while retaining reversible (unlocked) retention."
  }
  assert {
    condition     = can(regex("(?s)resource\\s+\"google_organization_iam_member\"\\s+\"breakglass\"\\s*\\{[^}]*\\$\\{[^}]*\\}[^}]*lifecycle\\s*\\{\\s*prevent_destroy\\s*=\\s*true", file("${path.module}/breakglass.tf")))
    error_message = "Direct emergency organization memberships must prevent accidental removal through input changes."
  }
}

run "emergency_grants_wait_for_the_complete_audit_path" {
  command = plan
  assert {
    # Dependency metadata is not exposed as a planned resource attribute.
    # Scope this check to the human grant resource's explicit dependency list.
    # A separate CLI graph regression verifies the actual acyclic paths.
    condition = alltrue([
      for prerequisite in [
        "google_monitoring_alert_policy.breakglass",
        "google_project_iam_member.breakglass_sink_writer",
        "google_access_context_manager_service_perimeter.craftedsignal",
      ] : strcontains(try(regex("(?s)depends_on\\s*=\\s*\\[([^]]*)\\]", split("resource \"google_organization_iam_custom_role\"", split("resource \"google_organization_iam_member\" \"breakglass\" {", file("${path.module}/breakglass.tf"))[1])[0])[0], ""), prerequisite)
    ])
    error_message = "Emergency grants must wait for the alert policy, sink writer permissions and completed perimeter, so partial audit setup cannot grant recovery authority."
  }
}

run "active_recovery_grants_only_human_recovery_roles_and_readonly_ci" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  assert {
    condition = (length(google_organization_iam_member.breakglass) == 4 && alltrue([
      for grant in google_organization_iam_member.breakglass :
      contains(["user:breakglass-one@craftedsignal.io"], grant.member) &&
      contains(["roles/resourcemanager.organizationAdmin", "roles/iam.denyAdmin", "roles/orgpolicy.policyAdmin", "roles/accesscontextmanager.policyAdmin"], grant.role) &&
      grant.org_id == var.org_id
      ])
    )
    error_message = "Only the dedicated emergency human may receive the four explicit organization recovery roles."
  }
  assert {
    condition = (toset(google_organization_iam_custom_role.breakglass_observer[0].permissions) == toset([
      "resourcemanager.organizations.get", "resourcemanager.organizations.getIamPolicy",
      "resourcemanager.projects.getIamPolicy", "logging.sinks.get", "iam.roles.get",
      ])
    )
    error_message = "The CI organization role must be strictly read-only metadata for refresh, never IAM/sink administration or log-entry access."
  }
  assert {
    condition = (google_organization_iam_member.breakglass_observer[0].member == "serviceAccount:${google_service_account.terraform.email}" &&
      google_organization_iam_member.breakglass_observer[0].role == google_organization_iam_custom_role.breakglass_observer[0].id &&
      google_project_iam_member.breakglass_monitoring[0].member == "serviceAccount:${google_service_account.terraform.email}" &&
      google_project_iam_member.breakglass_monitoring[0].role == google_project_iam_custom_role.breakglass_monitoring[0].id &&
      google_project_iam_member.breakglass_monitoring[0].project == var.project_id
    )
    error_message = "CI may receive only the custom observer and shared-project monitoring configuration roles."
  }
  assert {
    condition = (toset(google_project_iam_custom_role.breakglass_monitoring[0].permissions) == toset([
      "logging.buckets.create", "logging.buckets.get",
      "logging.operations.get",
      "logging.logMetrics.create", "logging.logMetrics.get", "logging.logMetrics.list",
      "monitoring.alertPolicies.create", "monitoring.alertPolicies.get",
      "monitoring.notificationChannels.create", "monitoring.notificationChannels.get", "monitoring.notificationChannels.list",
      ])
    )
    error_message = "Shared CI may create/read but cannot update/delete breakglass audit controls, grant IAM, write sinks or read log data."
  }
}

run "organization_audit_is_retained_and_alerted_from_its_destination_bucket" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  assert {
    condition = (google_logging_project_bucket_config.breakglass[0].location == "europe-west1" &&
      google_logging_project_bucket_config.breakglass[0].retention_days == 365 &&
      google_logging_project_bucket_config.breakglass[0].locked &&
      google_logging_project_bucket_config.breakglass[0].project == var.project_id &&
      google_logging_organization_sink.breakglass[0].include_children &&
      google_logging_organization_sink.breakglass[0].org_id == var.org_id &&
      google_logging_organization_sink.breakglass[0].destination == "logging.googleapis.com/${google_logging_project_bucket_config.breakglass[0].name}"
    )
    error_message = "Organization and child audit events must route to the dedicated EU bucket with locked one-year retention."
  }
  assert {
    condition = (alltrue(flatten([
      for email in var.breakglass_user_emails : [
        for clause in [
          "protoPayload.authenticationInfo.principalEmail = ${jsonencode(email)}",
          "protoPayload.authenticationInfo.serviceAccountDelegationInfo.firstPartyPrincipal.principalEmail = ${jsonencode(email)}",
          "protoPayload.metadata.policyDelta.bindingDeltas.member = ${jsonencode("user:${email}")}",
          "protoPayload.serviceData.policyDelta.bindingDeltas.member = ${jsonencode("user:${email}")}",
        ] : strcontains(google_logging_organization_sink.breakglass[0].filter, clause)
      ]
      ])) && alltrue([
      for audit_log in ["activity", "data_access", "system_event", "policy"] :
      strcontains(google_logging_organization_sink.breakglass[0].filter, "log_id(\"cloudaudit.googleapis.com/${audit_log}\")")
      ])
    )
    error_message = "The filter must match exact actors, delegation and modern/legacy IAM member deltas within Cloud Audit Logs."
  }
  assert {
    condition = (length(google_project_iam_member.breakglass_sink_writer) == 2 && alltrue([
      for grant in google_project_iam_member.breakglass_sink_writer :
      grant.project == var.project_id &&
      grant.member == google_logging_organization_sink.breakglass[0].writer_identity &&
      contains(["roles/logging.logWriter", "roles/logging.bucketWriter"], grant.role)
      ])
    )
    error_message = "Only the generated sink writer receives Logging writer roles, only in shared."
  }
  assert {
    condition = (google_logging_metric.breakglass[0].bucket_name == google_logging_project_bucket_config.breakglass[0].name &&
      google_logging_metric.breakglass[0].filter == google_logging_organization_sink.breakglass[0].filter &&
      google_logging_metric.breakglass[0].metric_descriptor[0].metric_kind == "DELTA" &&
      google_logging_metric.breakglass[0].metric_descriptor[0].value_type == "INT64" &&
      strcontains(google_monitoring_alert_policy.breakglass[0].conditions[0].condition_threshold[0].filter, "resource.type = \"logging_bucket\"") &&
      strcontains(google_monitoring_alert_policy.breakglass[0].conditions[0].condition_threshold[0].filter, "logging.googleapis.com/user/${google_logging_metric.breakglass[0].name}") &&
      google_monitoring_alert_policy.breakglass[0].conditions[0].condition_threshold[0].comparison == "COMPARISON_GT" &&
      google_monitoring_alert_policy.breakglass[0].conditions[0].condition_threshold[0].threshold_value == 0 &&
      google_monitoring_alert_policy.breakglass[0].conditions[0].condition_threshold[0].duration == "0s" &&
      length(google_monitoring_alert_policy.breakglass[0].conditions[0].condition_matched_log) == 0
    )
    error_message = "Alert on any bucket-scoped counter event; LogMatch must not be used for organization-origin logs."
  }
  assert {
    condition = (google_monitoring_notification_channel.breakglass[0].type == "email" &&
      google_monitoring_notification_channel.breakglass[0].enabled == false &&
      google_monitoring_notification_channel.breakglass[0].labels.email_address == var.breakglass_alert_email &&
      toset(google_monitoring_alert_policy.breakglass[0].notification_channels) == toset([data.google_monitoring_notification_channel.shared_alerts.name])
    )
    error_message = "The recovery alert must use native Slack and retain its former email channel disabled."
  }
}

run "accept_bare_emergency_account" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  assert {
    condition = length(google_organization_iam_member.breakglass) == 4 && alltrue([
      for grant in google_organization_iam_member.breakglass : grant.member == "user:breakglass@craftedsignal.io"
    ])
    error_message = "One dedicated emergency account must be sufficient for all four recovery roles."
  }
}

run "delayed_workspace_signins_remain_inside_the_alert_window" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  assert {
    # Workspace examples show successful/failed sign-ins arriving more than an
    # hour after event time. Log-based metrics assign those points to event time.
    condition = alltrue([for event in [
      { timestamp = "2026-11-15T00:00:00Z", receiveTimestamp = "2026-11-15T01:03:00Z" },
      { timestamp = "2026-11-15T00:00:00Z", receiveTimestamp = "2026-11-15T01:35:00Z" },
      { timestamp = "2026-11-15T00:00:00Z", receiveTimestamp = "2026-11-15T23:50:00Z" },
      ] : timecmp(timeadd(event.timestamp,
        google_monitoring_alert_policy.breakglass[0].conditions[0].condition_threshold[0].aggregations[0].alignment_period
      ), event.receiveTimestamp) >= 0
    ])
    error_message = "Delayed Workspace login events must still be in the rolling metric alert window when delivered; ten minutes can miss them entirely."
  }
}

run "reject_duplicate_accounts" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io", "breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_second_emergency_account" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io", "emergency.two@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_daily_operator" {
  command = plan
  variables {
    breakglass_user_emails = ["operator@reserved.example"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_non_dedicated_human" {
  command = plan
  variables {
    breakglass_user_emails = ["daily-user@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_service_account" {
  command = plan
  variables {
    breakglass_user_emails = ["emergency-two@project.iam.gserviceaccount.com"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_group_member_prefix" {
  command = plan
  variables {
    breakglass_user_emails = ["group:emergency-two@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_wildcard_and_alias" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-*@craftedsignal.io", "emergency-two+alias@craftedsignal.io"]
    breakglass_alert_email = "security-alerts@example.net"
  }
  expect_failures = [var.breakglass_user_emails]
}

run "reject_missing_alert_destination" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
  }
  expect_failures = [var.breakglass_alert_email]
}

run "reject_malformed_alert_destination" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "*"
  }
  expect_failures = [var.breakglass_alert_email]
}

run "reject_alert_delivery_to_emergency_account" {
  command = plan
  variables {
    breakglass_user_emails = ["breakglass-one@craftedsignal.io"]
    breakglass_alert_email = "breakglass-one@craftedsignal.io"
  }
  expect_failures = [var.breakglass_alert_email]
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
