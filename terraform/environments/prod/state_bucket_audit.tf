locals {
  prod_state_bucket_name        = "craftedsignal-tfstate-prod-589210153874"
  prod_state_expected_principal = "sa-terraform-prod@${var.project_id}.iam.gserviceaccount.com"

  # KMS cleanup lists encryption metadata before retaining or retiring key
  # versions. This never permits object-content reads or changes audit capture.
  prod_state_key_inventory_filter = templatefile("${path.module}/../../modules/monitoring/state-key-inventory-filter.tftpl", {
    bucket_name = local.prod_state_bucket_name
    principal   = "kms-version-cleanup@${var.project_id}.iam.gserviceaccount.com"
  })

  prod_state_audit_config_changes_filter = <<-EOT
    resource.type="project"
    AND resource.labels.project_id="${var.project_id}"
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

  prod_state_bucket_security_filter = <<-EOT
    resource.type="gcs_bucket"
    AND resource.labels.bucket_name=${jsonencode(local.prod_state_bucket_name)}
    AND log_id("cloudaudit.googleapis.com/activity")
    AND (
      protoPayload.methodName="storage.buckets.create"
      OR protoPayload.methodName="storage.buckets.update"
      OR protoPayload.methodName="storage.buckets.delete"
      OR protoPayload.methodName="storage.buckets.setIamPolicy"
      OR protoPayload.methodName="storage.setIamPermissions"
    )
  EOT

  prod_state_project_iam_filter = <<-EOT
    resource.type="project"
    AND resource.labels.project_id="${var.project_id}"
    AND log_id("cloudaudit.googleapis.com/activity")
    AND protoPayload.methodName="SetIamPolicy"
    AND (
      protoPayload.serviceData.policyDelta.bindingDeltas.role=~"^roles/storage[.].*"
      OR protoPayload.metadata.policyDelta.bindingDeltas.role=~"^roles/storage[.].*"
      OR protoPayload.serviceData.policyDelta.bindingDeltas.member="serviceAccount:${local.prod_state_expected_principal}"
      OR protoPayload.metadata.policyDelta.bindingDeltas.member="serviceAccount:${local.prod_state_expected_principal}"
      OR protoPayload.serviceData.policyDelta.auditConfigDeltas:*
      OR protoPayload.metadata.policyDelta.auditConfigDeltas:*
    )
  EOT

  prod_state_audit_sink_filter = <<-EOT
    (
      resource.type="gcs_bucket"
      AND resource.labels.bucket_name=${jsonencode(local.prod_state_bucket_name)}
      AND (
        log_id("cloudaudit.googleapis.com/data_access")
        OR (${local.prod_state_bucket_security_filter})
      )
    )
    OR (${local.prod_state_project_iam_filter})
    OR (${local.prod_state_audit_config_changes_filter})
  EOT

  prod_state_unexpected_access_filter = <<-EOT
    resource.type="gcs_bucket"
    AND resource.labels.bucket_name=${jsonencode(local.prod_state_bucket_name)}
    AND log_id("cloudaudit.googleapis.com/data_access")
    AND NOT (protoPayload.authenticationInfo.principalEmail="${local.prod_state_expected_principal}")
    AND NOT (${local.prod_state_key_inventory_filter})
  EOT
}

# The shared root owns the production project and its enabled APIs. Read those
# services here instead of managing the same API from two Terraform states.
data "google_project_service" "state_bucket_audit" {
  for_each = toset(["logging.googleapis.com", "monitoring.googleapis.com"])
  project  = var.project_id
  service  = each.value
}

resource "google_logging_project_bucket_config" "state_bucket_audit" {
  project        = var.project_id
  location       = var.region
  bucket_id      = "terraform-state-audit"
  description    = "Cloud Storage access and security-configuration audit events for the production Terraform state bucket."
  retention_days = 365
  locked         = true

  depends_on = [data.google_project_service.state_bucket_audit]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_project_sink" "state_bucket_audit" {
  project     = var.project_id
  name        = "terraform-state-audit"
  description = "Production state-bucket access, IAM and audit-configuration changes."
  destination = "logging.googleapis.com/${google_logging_project_bucket_config.state_bucket_audit.name}"
  filter      = local.prod_state_audit_sink_filter
  # Same-project log-bucket sinks have no writer identity; use the provider's
  # read-back value to avoid a perpetual update after creation.
  unique_writer_identity = true

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_metric" "state_bucket_unexpected_access" {
  project     = var.project_id
  name        = "terraform_state_unexpected_access"
  description = "Count unexpected production state access, excluding only Terraform and successful KMS encryption-metadata inventory lists."
  bucket_name = google_logging_project_bucket_config.state_bucket_audit.name
  filter      = local.prod_state_unexpected_access_filter

  metric_descriptor {
    metric_kind  = "DELTA"
    value_type   = "INT64"
    unit         = "1"
    display_name = "Unexpected production Terraform state access"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_logging_metric" "state_bucket_security_changes" {
  project     = var.project_id
  name        = "terraform_state_security_changes"
  description = "Count production state-bucket IAM, project Storage IAM, Logging, Monitoring and service-disable changes."
  bucket_name = google_logging_project_bucket_config.state_bucket_audit.name
  filter      = "(${local.prod_state_audit_config_changes_filter}) OR (${local.prod_state_bucket_security_filter}) OR (${local.prod_state_project_iam_filter})"

  metric_descriptor {
    metric_kind  = "DELTA"
    value_type   = "INT64"
    unit         = "1"
    display_name = "Production Terraform state security changes"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_monitoring_alert_policy" "state_bucket_unexpected_access" {
  severity              = "ERROR"
  project               = var.project_id
  display_name          = "Unexpected production Terraform state access"
  combiner              = "OR"
  enabled               = true
  notification_channels = [module.monitoring.slack_notification_channel_id]

  conditions {
    display_name = "Data access by a non-production Terraform identity"
    condition_threshold {
      filter          = "resource.type = \"logging_bucket\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.state_bucket_unexpected_access.name}\" AND resource.labels.project_id = \"${var.project_id}\" AND resource.labels.bucket_id = \"terraform-state-audit\" AND resource.labels.location = \"${var.region}\""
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
    content   = "Unexpected production state-bucket access occurred. Only the production Terraform identity and successful storage.objects.list encryption-metadata inventory by the production KMS cleanup account are expected. Object-content reads by KMS cleanup still alert. Review the matching entry in the locked production terraform-state-audit bucket."
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_monitoring_alert_policy" "state_bucket_security_changes" {
  severity              = "WARNING"
  project               = var.project_id
  display_name          = "Production Terraform state audit configuration changed"
  combiner              = "OR"
  enabled               = true
  notification_channels = [module.monitoring.slack_notification_channel_id]

  conditions {
    display_name = "State-bucket IAM or audit configuration change"
    condition_threshold {
      filter          = "resource.type = \"logging_bucket\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.state_bucket_security_changes.name}\" AND resource.labels.project_id = \"${var.project_id}\" AND resource.labels.bucket_id = \"terraform-state-audit\" AND resource.labels.location = \"${var.region}\""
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
    content   = "A production state-bucket permission, project Storage IAM, Logging, Monitoring alert, or service-disable event occurred. Review the actor and binding delta in the locked production terraform-state-audit bucket. Expected Terraform changes also notify."
  }

  lifecycle {
    prevent_destroy = true
  }
}
