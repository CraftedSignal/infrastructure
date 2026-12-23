# Scanner telemetry carries a fixed status, fixed reason codes and the run
# identity. Inventories and findings stay in the private report.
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
  filter  = local.runtime_security_failure_filter
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Superseded by runtime_security_failure_reason, which names the reason and the
# run. It stays, disabled, because a deployment plan may not delete a resource.
resource "google_monitoring_alert_policy" "runtime_security_failure" {
  severity              = "ERROR"
  count                 = local.breakglass_enabled ? 1 : 0
  project               = var.project_id
  display_name          = "Runtime security scan or private archive failed (superseded, no reason)"
  combiner              = "OR"
  enabled               = false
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

locals {
  runtime_security_failure_filter = "resource.type=\"global\" AND log_id(\"runtime-security-status\") AND jsonPayload.status=\"failure\""
}

# One notification per failed run, naming why it failed and which run it was.
resource "google_monitoring_alert_policy" "runtime_security_failure_reason" {
  severity              = "ERROR"
  count                 = local.breakglass_enabled ? 1 : 0
  project               = var.project_id
  display_name          = "Runtime security scan or private archive failed"
  combiner              = "OR"
  enabled               = true
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]
  conditions {
    display_name = "A scanner run reported failure"
    condition_matched_log {
      filter = local.runtime_security_failure_filter
      label_extractors = {
        "reason"      = "EXTRACT(jsonPayload.reason)"
        "run_id"      = "EXTRACT(jsonPayload.run_id)"
        "run_attempt" = "EXTRACT(jsonPayload.run_attempt)"
      }
    }
  }
  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit { period = "300s" }
    auto_close = "3600s"
  }
  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      ## Runtime security scan or private archive failed

      **Reason:** $${log.extracted_label.reason}
      **Run:** https://github.com/CraftedSignal/infrastructure/actions/runs/$${log.extracted_label.run_id} (attempt $${log.extracted_label.run_attempt})
      **Private report:** `runs/$${log.extracted_label.run_id}-$${log.extracted_label.run_attempt}.json.gz` in the restricted runtime security report bucket (`summary.json` lists each issue with its resource).

      What each reason asks for:

      - `high_critical_vulnerabilities`: a running image has a HIGH or CRITICAL finding. Read the `scan-N.json` files of the report, then update or rebuild that image.
      - `git_pin_drift`: a running first-party image differs from its pin in Git. Deploy the pinned release, or pin the release that runs.
      - `first_party_git_pin_missing`: an image from our registry runs without a reviewed pin. Add its pin to `tools/runtime-security/config.json`, or stop the workload.
      - `required_artifact_missing`: a required workload was not found running.
      - `command_failed`, `command_timeout`, `stale_or_invalid_vulnerability_database`: the scanner could not read or scan an image. Check its registry access for that repository, then rerun the workflow.
      - `missing_container_runtime_state`: the scan raced a rollout. Rerun the workflow.
      - `cloud_run_reconciling`: a Cloud Run rollout was still unfinished after the scan had waited for it, or a Cloud Run job changed while the scan read it. Check that the newest revision of the service is ready, then rerun the workflow.
      - `private_archive_failed`: the report was not stored. Check the scanner's access to the report bucket.
      - `scan_not_run`, `scan_failed_without_summary`, `scan_failed_unclassified`, `status_entry_failed`: the run broke before it could name a cause. Read the Actions run.

      Any other code is a fixed scanner diagnostic; `summary.json` names the affected resource.
    EOT
  }
}

# GitHub starts the twice-daily scheduled scan up to half a day late and now and
# then skips a slot, so two scans that both ran can lie more than a day apart
# (27 hours measured). One skipped slot plus the longest delay seen is 35 hours:
# the alert waits 36. A PromQL alert may look back at most 25 hours over a
# log-based metric and hold its condition for at most 24, so the wait is the
# sum of a lookback and a hold. A status that arrives in between ends the hold.
locals {
  runtime_security_absent_lookback_hours = 24
  runtime_security_absent_hold_hours     = 12
  runtime_security_absent_hours          = local.runtime_security_absent_lookback_hours + local.runtime_security_absent_hold_hours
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
    display_name = "No scanner status for ${local.runtime_security_absent_hours} hours"
    condition_prometheus_query_language {
      query               = "absent_over_time(logging_googleapis_com:user_${google_logging_metric.runtime_security_status.name}{monitored_resource=\"global\"}[${local.runtime_security_absent_lookback_hours}h])"
      duration            = "${local.runtime_security_absent_hold_hours * 3600}s"
      evaluation_interval = "300s"
    }
  }
  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      No runtime scanner status arrived for ${local.runtime_security_absent_hours} hours: neither a success nor a failure.

      Scans are scheduled twice daily. GitHub starts them hours late and skips a slot now and then, which this wait already allows for, so by now at least two slots in a row have not reported.

      1. Open the "Runtime artifact security" workflow in the Actions tab of the infrastructure repository. Is the workflow still enabled, and when did its last scheduled run start?
      2. If a run started but wrote no status, read the step it stopped at: Actions admission, authentication to Google Cloud, job execution, or the status write to Logging.
      3. Start a run by hand (Run workflow). This alert closes by itself once a status arrives.

      Activate this policy only after a real status point has been observed.
    EOT
  }
}
