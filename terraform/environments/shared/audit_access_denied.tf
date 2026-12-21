resource "google_monitoring_alert_policy" "audit_access_denied" {
  project               = var.project_id
  display_name          = "Audited Access Denied (shared)"
  combiner              = "OR"
  enabled               = true
  notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]

  depends_on = [google_project_iam_member.state_bucket_audit_config]

  conditions {
    display_name = "Permission or Kubernetes access denied"
    condition_matched_log {
      filter = <<-EOT
        protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"
        AND (${trimspace(file("${path.module}/../../modules/monitoring/filters/audit_access_denied.filter"))})
        AND NOT ${trimspace(file("${path.module}/../../modules/monitoring/filters/audit_access_denied_anonymous_registry_read.filter"))}
      EOT
      label_extractors = {
        "principal" = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "service"   = "EXTRACT(protoPayload.serviceName)"
        "method"    = "EXTRACT(protoPayload.methodName)"
        "resource"  = "EXTRACT(protoPayload.resourceName)"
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
      ## Audited access denied (shared)

      **Principal:** $${log.extracted_label.principal}
      **Service:** $${log.extracted_label.service}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      Inspect the audit log for the denial reason and determine whether a workload
      is broken or the attempt is unexpected. Do not grant access without review.
      The alert covers emitted audit logs; not every service emits every denied call.
      Registry reads without any identity that the service perimeter stops are
      logged but not alerted: registry clients send them before they log in.
    EOT
  }
}
