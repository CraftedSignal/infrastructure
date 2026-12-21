locals {
  production_state_bucket_name = "craftedsignal-tfstate-prod-589210153874"
  production_state_key_inventory_filter = templatefile("${path.module}/../../modules/monitoring/state-key-inventory-filter.tftpl", {
    bucket_name = local.production_state_bucket_name
    principal   = "kms-version-cleanup@${var.prod_project_id}.iam.gserviceaccount.com"
  })

  terraform_state_bucket_principals = {
    "craftedsignal-tfstate" = var.state_backends_migrated ? toset([]) : var.shared_state_backend_migrated ? toset([
      "sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com",
      ]) : toset([
      "sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com",
      "sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com",
    ])
    "craftedsignal-tfstate-shared-671785339580" = toset([
      "sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com",
    ])
    (local.production_state_bucket_name) = toset([
      "sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com",
    ])
  }

  terraform_state_bucket_names_filter = join(" OR ", [
    for bucket in keys(local.terraform_state_bucket_principals) :
    "resource.labels.bucket_name = ${jsonencode(bucket)}"
  ])

  terraform_state_non_terraform_access_filter = join(" OR ", [
    for bucket, principals in local.terraform_state_bucket_principals :
    length(principals) == 0 ? "(resource.labels.bucket_name = ${jsonencode(bucket)})" : format(
      "(resource.labels.bucket_name = %s AND NOT (%s))",
      jsonencode(bucket),
      join(" OR ", [
        for principal in principals :
        "protoPayload.authenticationInfo.principalEmail = ${jsonencode(principal)}"
      ])
    )
  ])

  terraform_state_audit_sink_filter = <<-EOT
    (
      resource.type="gcs_bucket"
      AND (${local.terraform_state_bucket_names_filter})
      AND (
        log_id("cloudaudit.googleapis.com/data_access")
        OR (
          log_id("cloudaudit.googleapis.com/activity")
          AND (
            protoPayload.methodName="storage.buckets.create"
            OR protoPayload.methodName="storage.buckets.update"
            OR protoPayload.methodName="storage.buckets.delete"
            OR protoPayload.methodName="storage.buckets.setIamPolicy"
            OR protoPayload.methodName="storage.setIamPermissions"
          )
        )
      )
    )
    OR (
      resource.type="project"
      AND resource.labels.project_id="${var.project_id}"
      AND log_id("cloudaudit.googleapis.com/activity")
      AND protoPayload.methodName="SetIamPolicy"
      AND (
        protoPayload.serviceData.policyDelta.bindingDeltas.role=~"^roles/storage[.].*"
        OR protoPayload.metadata.policyDelta.bindingDeltas.role=~"^roles/storage[.].*"
        OR protoPayload.serviceData.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformProdStateObjects"
        OR protoPayload.metadata.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformProdStateObjects"
        OR protoPayload.serviceData.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformStateList"
        OR protoPayload.metadata.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformStateList"
        OR protoPayload.serviceData.policyDelta.bindingDeltas.member="serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
        OR protoPayload.metadata.policyDelta.bindingDeltas.member="serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
        OR protoPayload.serviceData.policyDelta.auditConfigDeltas:*
        OR protoPayload.metadata.policyDelta.auditConfigDeltas:*
      )
    )
    OR (${local.terraform_state_audit_config_changes_filter})
  EOT

  # Bucket metadata lookups do not read state objects. Keep them in the audit
  # sink; exclude only this method from the page. NOT retains missing methods.
  terraform_state_non_terraform_access_metric_filter = <<-EOT
    resource.type="gcs_bucket"
    AND log_id("cloudaudit.googleapis.com/data_access")
    AND NOT protoPayload.methodName="storage.buckets.get"
    AND (${local.terraform_state_non_terraform_access_filter})
    AND NOT (${local.production_state_key_inventory_filter})
  EOT

  terraform_state_bucket_security_changes_metric_filter = local.terraform_state_org_security_change_filter

  terraform_state_audit_config_changes_filter = <<-EOT
    resource.type="project"
    AND (
      resource.labels.project_id="${var.project_id}"
      OR resource.labels.project_id="${var.prod_project_id}"
    )
    AND log_id("cloudaudit.googleapis.com/activity")
    AND (
      protoPayload.serviceName="logging.googleapis.com"
      OR protoPayload.serviceName="monitoring.googleapis.com"
      OR (
        protoPayload.serviceName="serviceusage.googleapis.com"
        AND protoPayload.methodName=~".*DisableService"
      )
    )
  EOT

  terraform_state_org_project_iam_filter = <<-EOT
    resource.type="project"
    AND (
      resource.labels.project_id="${var.project_id}"
      OR resource.labels.project_id="${var.prod_project_id}"
    )
    AND log_id("cloudaudit.googleapis.com/activity")
    AND protoPayload.methodName="SetIamPolicy"
    AND (
      protoPayload.serviceData.policyDelta.bindingDeltas.role=~"^roles/storage[.].*"
      OR protoPayload.metadata.policyDelta.bindingDeltas.role=~"^roles/storage[.].*"
      OR protoPayload.serviceData.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformProdStateObjects"
      OR protoPayload.metadata.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformProdStateObjects"
      OR protoPayload.serviceData.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformStateList"
      OR protoPayload.metadata.policyDelta.bindingDeltas.role="projects/${var.project_id}/roles/terraformStateList"
      OR protoPayload.serviceData.policyDelta.bindingDeltas.member="serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
      OR protoPayload.metadata.policyDelta.bindingDeltas.member="serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
      OR protoPayload.serviceData.policyDelta.bindingDeltas.member="serviceAccount:sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"
      OR protoPayload.metadata.policyDelta.bindingDeltas.member="serviceAccount:sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"
      OR protoPayload.serviceData.policyDelta.auditConfigDeltas:*
      OR protoPayload.metadata.policyDelta.auditConfigDeltas:*
    )
  EOT

  terraform_state_org_sink_filter = <<-EOT
    (
      resource.type="gcs_bucket"
      AND (${local.terraform_state_bucket_names_filter})
      AND (
        log_id("cloudaudit.googleapis.com/data_access")
        OR (
          log_id("cloudaudit.googleapis.com/activity")
          AND (
            protoPayload.methodName="storage.buckets.create"
            OR protoPayload.methodName="storage.buckets.update"
            OR protoPayload.methodName="storage.buckets.delete"
            OR protoPayload.methodName="storage.buckets.setIamPolicy"
            OR protoPayload.methodName="storage.setIamPermissions"
          )
        )
      )
    )
    OR (${local.terraform_state_org_project_iam_filter})
    OR (${local.terraform_state_audit_config_changes_filter})
    OR (
      resource.type="organization"
      AND log_id("cloudaudit.googleapis.com/activity")
      AND protoPayload.serviceName="logging.googleapis.com"
      AND protoPayload.methodName=~".*Sink"
    )
  EOT

  terraform_state_org_security_change_filter = <<-EOT
    (
      resource.type="gcs_bucket"
      AND (${local.terraform_state_bucket_names_filter})
      AND log_id("cloudaudit.googleapis.com/activity")
      AND (
        protoPayload.methodName="storage.buckets.create"
        OR protoPayload.methodName="storage.buckets.update"
        OR protoPayload.methodName="storage.buckets.delete"
        OR protoPayload.methodName="storage.buckets.setIamPolicy"
        OR protoPayload.methodName="storage.setIamPermissions"
      )
    )
    OR (${local.terraform_state_org_project_iam_filter})
    OR (${local.terraform_state_audit_config_changes_filter})
    OR (
      resource.type="organization"
      AND log_id("cloudaudit.googleapis.com/activity")
      AND protoPayload.serviceName="logging.googleapis.com"
      AND protoPayload.methodName=~".*Sink"
    )
  EOT
}

# These are the same shared-project APIs previously managed for break-glass
# monitoring. Move their state rather than destroying and re-creating them.
moved {
  from = google_project_service.breakglass
  to   = google_project_service.state_bucket_audit
}

resource "google_project_service" "state_bucket_audit" {
  for_each           = toset(["logging.googleapis.com", "monitoring.googleapis.com"])
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false

  depends_on = [google_project_iam_member.terraform_service_usage]
}

# CI maintains managed metric filters and alert policies. LogMatch edits replace
# internal Logging notification rules. Sink/log storage rewrites and deletion,
# and alert-policy deletion, remain outside this role; retention stays locked.
resource "google_project_iam_custom_role" "state_bucket_audit_config" {
  project     = var.project_id
  role_id     = "terraformStateBucketAuditConfig"
  title       = "Terraform state bucket audit configuration"
  description = "Maintain managed state-audit metrics and log alerts without log-storage or sink rewrites."
  permissions = [
    "logging.buckets.create",
    "logging.buckets.get",
    "logging.buckets.list",
    "logging.logMetrics.create",
    "logging.logMetrics.get",
    "logging.logMetrics.list",
    "logging.logMetrics.update",
    "logging.notificationRules.create",
    "logging.notificationRules.delete",
    "logging.operations.get",
    "logging.sinks.create",
    "logging.sinks.get",
    "logging.sinks.list",
    "monitoring.alertPolicies.create",
    "monitoring.alertPolicies.get",
    "monitoring.alertPolicies.update",
    "monitoring.notificationChannels.get",
    "monitoring.notificationChannels.list",
  ]
}

resource "google_project_iam_member" "state_bucket_audit_config" {
  project = var.project_id
  role    = google_project_iam_custom_role.state_bucket_audit_config.id
  member  = "serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "state_bucket_org_sink_writer" {
  for_each = var.state_audit_organization_sink_writer_identity == "" ? toset([]) : toset([var.state_audit_organization_sink_writer_identity])

  project = var.project_id
  role    = "roles/logging.bucketWriter"
  member  = each.value
}

resource "google_logging_project_bucket_config" "state_bucket_audit" {
  project        = var.project_id
  location       = "europe-west1"
  bucket_id      = "terraform-state-audit"
  description    = "Cloud Storage access and IAM policy audit events for Terraform state buckets."
  retention_days = 365
  locked         = true

  depends_on = [
    google_project_service.state_bucket_audit,
    google_project_iam_member.state_bucket_audit_config,
    google_access_context_manager_service_perimeter.craftedsignal,
  ]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_project_sink" "state_bucket_audit" {
  project     = var.project_id
  name        = "terraform-state-audit"
  description = "State-bucket data access and storage IAM policy changes."
  destination = "logging.googleapis.com/${google_logging_project_bucket_config.state_bucket_audit.name}"
  filter      = local.terraform_state_audit_sink_filter
  # The provider reads this as true when the API omits the identity. Same-project
  # log-bucket sinks have no writer identity and need no additional IAM grant.
  unique_writer_identity = true

  depends_on = [
    google_project_iam_member.state_bucket_audit_config,
    google_access_context_manager_service_perimeter.craftedsignal,
  ]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_metric" "state_bucket_non_terraform_access" {
  project     = var.project_id
  name        = "terraform_state_non_terraform_access"
  description = "Count state-bucket data access by identities not expected for that bucket."
  bucket_name = google_logging_project_bucket_config.state_bucket_audit.name
  filter      = local.terraform_state_non_terraform_access_metric_filter

  depends_on = [
    google_project_iam_member.state_bucket_audit_config,
    google_access_context_manager_service_perimeter.craftedsignal,
  ]

  metric_descriptor {
    metric_kind  = "DELTA"
    value_type   = "INT64"
    unit         = "1"
    display_name = "Unexpected Terraform state bucket access"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_metric" "state_bucket_security_changes" {
  project     = var.project_id
  name        = "terraform_state_bucket_security_changes"
  description = "Count state-bucket creation, configuration, IAM, and project Storage Admin grant changes."
  bucket_name = google_logging_project_bucket_config.state_bucket_audit.name
  filter      = local.terraform_state_bucket_security_changes_metric_filter

  depends_on = [
    google_project_iam_member.state_bucket_audit_config,
    google_access_context_manager_service_perimeter.craftedsignal,
  ]

  metric_descriptor {
    metric_kind  = "DELTA"
    value_type   = "INT64"
    unit         = "1"
    display_name = "Terraform state bucket IAM policy changes"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_monitoring_alert_policy" "state_bucket_non_terraform_access" {
  severity              = "ERROR"
  project               = var.project_id
  display_name          = "Unexpected Terraform state bucket access"
  combiner              = "OR"
  enabled               = true
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]

  conditions {
    display_name = "Data access by an unexpected principal"
    condition_threshold {
      filter          = "resource.type = \"logging_bucket\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.state_bucket_non_terraform_access.name}\" AND resource.labels.project_id = \"${var.project_id}\" AND resource.labels.bucket_id = \"terraform-state-audit\" AND resource.labels.location = \"europe-west1\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "Unexpected Terraform state-bucket access occurred. Successful storage.objects.list encryption-metadata inventory by the production KMS cleanup account on the production bucket is expected; its object-content reads still alert. Review the matching entry in the locked terraform-state-audit bucket. Accesses to the legacy bucket after migration also alert."
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_monitoring_alert_policy" "state_bucket_security_changes" {
  severity              = "WARNING"
  project               = var.project_id
  display_name          = "Terraform state bucket or Storage Admin security changed"
  combiner              = "OR"
  enabled               = true
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]

  conditions {
    display_name = "Bucket lifecycle/IAM or project Storage Admin policy operation"
    condition_threshold {
      filter          = "resource.type = \"logging_bucket\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.state_bucket_security_changes.name}\" AND resource.labels.project_id = \"${var.project_id}\" AND resource.labels.bucket_id = \"terraform-state-audit\" AND resource.labels.location = \"europe-west1\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }

      trigger {
        count = 1
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = "Cloud Storage emitted a bucket create, update, delete, or setIamPolicy event for a current or legacy Terraform state bucket; project IAM changed a Storage Admin grant or the shared Terraform identity's role; or Logging, Monitoring alert, or service-disable configuration changed. Review the actor and binding delta in the locked terraform-state-audit bucket; expected Terraform changes also alert."
  }

  lifecycle {
    prevent_destroy = true
  }
}
