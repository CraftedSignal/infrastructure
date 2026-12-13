# Scanner telemetry contains only a fixed status, never inventories or findings.
variable "runtime_security_monitoring_active" {
  description = "Enable the missing-run alert after the public scanner has produced a verified status sample."
  type        = bool
  default     = false
}

resource "google_project_iam_custom_role" "runtime_security_status_writer" {
  project     = var.project_id
  role_id     = "runtimeSecurityStatusWriter"
  title       = "Runtime security status writer"
  permissions = ["logging.logEntries.create"]
}

resource "google_project_iam_member" "runtime_security_status_writer" {
  project = var.project_id
  role    = google_project_iam_custom_role.runtime_security_status_writer.name
  member  = "serviceAccount:sa-runtime-security@${var.project_id}.iam.gserviceaccount.com"
}

resource "google_logging_metric" "runtime_security_status" {
  project = var.project_id
  name    = "runtime_security_scanner_status"
  filter  = "resource.type=\"global\" AND log_id(\"runtime-security-status\") AND (jsonPayload.status=\"success\" OR jsonPayload.status=\"failure\")"
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

resource "google_logging_metric" "runtime_security_failure" {
  project = var.project_id
  name    = "runtime_security_scanner_failure"
  filter  = "resource.type=\"global\" AND log_id(\"runtime-security-status\") AND jsonPayload.status=\"failure\""
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

resource "google_monitoring_alert_policy" "runtime_security_failure" {
  severity              = "ERROR"
  count                 = local.breakglass_enabled ? 1 : 0
  project               = var.project_id
  display_name          = "Runtime security scan or private archive failed"
  combiner              = "OR"
  enabled               = true
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]
  conditions {
    display_name = "A scanner run reported failure"
    condition_threshold {
      filter          = "resource.type = \"global\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.runtime_security_failure.name}\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "3600s"
        per_series_aligner = "ALIGN_SUM"
      }
      trigger { count = 1 }
    }
  }
  documentation {
    mime_type = "text/markdown"
    content   = "A runtime scan or its private report archive failed. Inspect the Actions run and the restricted runtime security report bucket; public logs contain status only."
  }
}

resource "google_monitoring_alert_policy" "runtime_security_absent" {
  severity              = "WARNING"
  count                 = local.breakglass_enabled ? 1 : 0
  project               = var.project_id
  display_name          = "Runtime security scanner has not reported"
  combiner              = "OR"
  enabled               = var.runtime_security_monitoring_active
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]
  conditions {
    display_name = "No scanner status for 23 hours"
    condition_absent {
      filter   = "resource.type = \"global\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.runtime_security_status.name}\""
      duration = "82800s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
      trigger { count = 1 }
    }
  }
  documentation {
    mime_type = "text/markdown"
    content   = "No runtime scanner status arrived for 23 hours. Check Actions admission, authentication, job execution, and Monitoring. Activate this policy only after a real status point has been observed. Scans are scheduled twice daily."
  }
}
