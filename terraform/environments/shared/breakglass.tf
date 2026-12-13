# Inactive preparation until the dedicated Cloud Identity account, SSO exemption,
# offline FIDO custody and fresh emergency logins have been verified manually.
# Names are a guardrail, not evidence that accounts exist or are independent.
variable "breakglass_user_emails" {
  description = "Empty while inactive, or exactly one existing dormant emergency human account. Routine infrastructure changes use GitHub's keyless Terraform service accounts; directory credentials and FIDO keys stay outside Terraform."
  type        = list(string)
  default     = []

  validation {
    condition = length(var.breakglass_user_emails) <= 1 && alltrue([
      for email in var.breakglass_user_emails :
      can(regex("^(breakglass|emergency)([.-][a-z0-9][a-z0-9._-]*)?@craftedsignal[.]io$", email)) && email != var.human_operator_email
    ])
    error_message = "Supply [] while unprovisioned, or exactly one lowercase breakglass/emergency human account at craftedsignal.io, optionally with a .name or -name suffix; no daily operator, aliases, member prefixes, groups, service accounts or wildcards."
  }
}

variable "breakglass_alert_email" {
  description = "Dedicated verified emergency activity notification address, separate from the emergency accounts. Required for activation; an independent external mailbox is recommended."
  type        = string
  default     = ""

  validation {
    condition = (var.breakglass_alert_email == "" && length(var.breakglass_user_emails) == 0) || (
      can(regex("^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?([.][A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$", var.breakglass_alert_email)) &&
      !contains(var.breakglass_user_emails, lower(var.breakglass_alert_email))
    )
    error_message = "Active recovery requires a valid alert email separate from every emergency account; a supplied inactive address must also be valid."
  }
}

locals {
  breakglass_enabled = length(var.breakglass_user_emails) > 0
  breakglass_recovery_roles = toset([
    "roles/resourcemanager.organizationAdmin",
    "roles/iam.denyAdmin",
    "roles/orgpolicy.policyAdmin",
    "roles/accesscontextmanager.policyAdmin",
  ])
  breakglass_memberships = {
    for pair in setproduct(toset(var.breakglass_user_emails), local.breakglass_recovery_roles) :
    "${pair[0]}|${pair[1]}" => { email = pair[0], role = pair[1] }
  }
  breakglass_bucket_id  = "breakglass-audit"
  breakglass_metric_id  = "breakglass_activity"
  breakglass_audit_logs = ["activity", "data_access", "system_event", "policy"]
  # Equality is intentional: never use substring matching for actor/member IDs.
  # Workspace sign-ins use this same principalEmail + data_access audit shape.
  # Their arrival requires Google Admin's Google Cloud data-sharing setting.
  # Delegation records catch use of a service account by an emergency human;
  # member deltas catch granting/removing their access by a different actor.
  breakglass_audit_filter = local.breakglass_enabled ? format("(%s) AND (%s)",
    join(" OR ", [for audit_log in local.breakglass_audit_logs : "log_id(\"cloudaudit.googleapis.com/${audit_log}\")"]),
    join(" OR ", flatten([
      for email in sort(tolist(var.breakglass_user_emails)) : [
        "protoPayload.authenticationInfo.principalEmail = ${jsonencode(email)}",
        "protoPayload.authenticationInfo.serviceAccountDelegationInfo.firstPartyPrincipal.principalEmail = ${jsonencode(email)}",
        "protoPayload.metadata.policyDelta.bindingDeltas.member = ${jsonencode("user:${email}")}",
        "protoPayload.serviceData.policyDelta.bindingDeltas.member = ${jsonencode("user:${email}")}",
      ]
    ]))
  ) : null
}

# Initial activation is a HUMAN bootstrap: the existing authorized administrator
# needs organization Role Admin (iam.roles create/update), organization IAM
# policy administration, organization sink create/update, and shared-project IAM
# policy administration to create/bind these custom roles and writer grants.
# CI receives no organization IAM writes or sink writes. Future changes to
# organization memberships/roles/sinks therefore also require the human path.
resource "google_organization_iam_member" "breakglass" {
  for_each = local.breakglass_memberships
  org_id   = var.org_id
  role     = each.value.role
  member   = "user:${each.value.email}"

  # Grant recovery authority only after Terraform has configured the complete
  # audit path. A bootstrap failure in the sink writer, perimeter or alert
  # must stop before these powerful human memberships can be created.
  # Successful resource creation does not replace the manual delivery drill.
  depends_on = [
    google_monitoring_alert_policy.breakglass,
    google_project_iam_member.breakglass_sink_writer,
    google_access_context_manager_service_perimeter.craftedsignal,
  ]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_organization_iam_custom_role" "breakglass_observer" {
  count       = local.breakglass_enabled ? 1 : 0
  org_id      = var.org_id
  role_id     = "breakglassObserver"
  title       = "Breakglass Terraform metadata observer"
  description = "Read-only organization/project IAM and recovery sink/role metadata for drift refresh; no grants, sink administration or log entries."
  permissions = [
    "resourcemanager.organizations.get",
    "resourcemanager.organizations.getIamPolicy",
    "resourcemanager.projects.getIamPolicy",
    "logging.sinks.get",
    "iam.roles.get",
  ]

  depends_on = [google_organization_iam_member.breakglass_bootstrap]
}

resource "google_organization_iam_member" "breakglass_observer" {
  count  = local.breakglass_enabled ? 1 : 0
  org_id = var.org_id
  role   = google_organization_iam_custom_role.breakglass_observer[0].id
  member = "serviceAccount:${google_service_account.terraform.email}"
}

# Preserve normal-human metadata refresh after the temporary write roles and
# role-viewer foundation are removed. This is the same read-only role as CI;
# neither membership adds organization writes or access to audit-log contents.
resource "google_organization_iam_member" "breakglass_human_observer" {
  count  = local.breakglass_enabled ? 1 : 0
  org_id = var.org_id
  role   = google_organization_iam_custom_role.breakglass_observer[0].id
  member = "user:${var.human_operator_email}"
}

# CI may create and read breakglass logging, metric, alert and channel controls,
# but cannot rewrite or delete them. The bucket has locked retention; no sink
# writes, log-entry access or custom-role administration is delegated here.
resource "google_project_iam_custom_role" "breakglass_monitoring" {
  count       = local.breakglass_enabled ? 1 : 0
  project     = var.project_id
  role_id     = "breakglassMonitoringConfig"
  title       = "Breakglass logging and alert configuration"
  description = "Shared-project bucket, log-metric, alert and notification-channel configuration only."
  permissions = [
    "logging.buckets.create", "logging.buckets.get",
    "logging.operations.get", # Provider 8.11.0 uses createAsync and polls its operation.
    "logging.logMetrics.create", "logging.logMetrics.get", "logging.logMetrics.list",
    "monitoring.alertPolicies.create", "monitoring.alertPolicies.get",
    "monitoring.notificationChannels.create", "monitoring.notificationChannels.get", "monitoring.notificationChannels.list",
  ]
}

resource "google_project_iam_member" "breakglass_monitoring" {
  count   = local.breakglass_enabled ? 1 : 0
  project = var.project_id
  role    = google_project_iam_custom_role.breakglass_monitoring[0].id
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

resource "google_logging_project_bucket_config" "breakglass" {
  count          = local.breakglass_enabled ? 1 : 0
  project        = var.project_id
  location       = "europe-west1"
  bucket_id      = local.breakglass_bucket_id
  description    = "Dedicated organization emergency access audit trail."
  retention_days = 365
  locked         = true

  depends_on = [google_project_service.state_bucket_audit]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_organization_sink" "breakglass" {
  count            = local.breakglass_enabled ? 1 : 0
  org_id           = var.org_id
  name             = "breakglass-audit"
  description      = "Organization and child audit events involving dedicated emergency identities."
  include_children = true
  destination      = "logging.googleapis.com/${google_logging_project_bucket_config.breakglass[0].name}"
  filter           = local.breakglass_audit_filter

  # Establish a durable sink-read path before a sink can exist. Together with
  # the role-viewer foundation, this keeps partial applies refreshable when the
  # temporary write roles expire. Permission propagation is checked using ADC.
  depends_on = [google_organization_iam_member.breakglass_human_observer]
}

resource "google_project_iam_member" "breakglass_sink_writer" {
  for_each = local.breakglass_enabled ? toset(["roles/logging.logWriter", "roles/logging.bucketWriter"]) : toset([])
  project  = var.project_id
  role     = each.value
  member   = google_logging_organization_sink.breakglass[0].writer_identity
}

# Bucket scope is essential: project-scoped metrics cannot count the routed
# organization-origin events. See Logging's bucket-scoped log-based metrics.
resource "google_logging_metric" "breakglass" {
  count       = local.breakglass_enabled ? 1 : 0
  project     = var.project_id
  name        = local.breakglass_metric_id
  description = "Count emergency actor, delegated actor and IAM member-change audit events in the dedicated bucket."
  bucket_name = google_logging_project_bucket_config.breakglass[0].name
  filter      = local.breakglass_audit_filter

  metric_descriptor {
    metric_kind  = "DELTA"
    value_type   = "INT64"
    unit         = "1"
    display_name = "Emergency identity audit events"
  }
}

resource "google_monitoring_notification_channel" "breakglass" {
  count        = local.breakglass_enabled ? 1 : 0
  project      = var.project_id
  display_name = "Emergency identity activity email"
  enabled      = false
  type         = "email"
  labels       = { email_address = var.breakglass_alert_email }

  depends_on = [google_project_service.state_bucket_audit]
}

resource "google_monitoring_alert_policy" "breakglass" {
  count                 = local.breakglass_enabled ? 1 : 0
  project               = var.project_id
  display_name          = "Emergency account sign-in or activity requires review"
  combiner              = "OR"
  enabled               = true
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]

  conditions {
    display_name = "Any emergency actor, delegated actor or IAM member-change event"
    condition_threshold {
      filter          = "resource.type = \"logging_bucket\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.breakglass[0].name}\" AND resource.labels.project_id = \"${var.project_id}\" AND resource.labels.bucket_id = \"${local.breakglass_bucket_id}\" AND resource.labels.location = \"europe-west1\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        # Workspace sign-ins can arrive hours after their event timestamp.
        # A 10-minute window can miss those historical metric points entirely.
        # Coalesce activity into one incident across a full day's lookback.
        alignment_period     = "86400s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
      trigger {
        count = 1
      }
    }
  }

  documentation {
    mime_type = "text/markdown"
    content   = "The dormant emergency account signed in, was used, delegated access, or had IAM membership changed. Confirm the incident and inspect the dedicated EU audit bucket. Sign-in coverage requires enabled and verified Workspace/Cloud Identity Login Audit sharing into Google Cloud. A rolling 24-hour window accommodates delayed login events and coalesces activity into one incident; this is not a notification for every login. Workspace delivery plus metric ingestion adds latency, and events older than the supported window can be missed. A fresh sign-in and observed notification delivery are activation prerequisites. Routine infrastructure changes use GitHub's Terraform service accounts."
  }
}
