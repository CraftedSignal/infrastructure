# gcp-infrastructure/terraform/modules/monitoring/outputs.tf
# Outputs for the monitoring module

################################################################################
# NOTIFICATION CHANNELS
################################################################################

output "slack_notification_channel_id" {
  description = "ID of the Slack notification channel"
  value       = google_monitoring_notification_channel.slack.name
}

output "slack_notification_channel_name" {
  description = "Display name of the Slack notification channel"
  value       = google_monitoring_notification_channel.slack.display_name
}

################################################################################
# UPTIME CHECK
################################################################################

output "uptime_check_id" {
  description = "ID of the application uptime check"
  value       = google_monitoring_uptime_check_config.app.uptime_check_id
}

################################################################################
# ALERT POLICY IDs
# Useful for external references and testing
################################################################################

# Existing alerts
output "alert_policy_pod_crash_loop_id" {
  description = "ID of the pod crash loop alert policy"
  value       = google_monitoring_alert_policy.pod_crash_loop.name
}

output "alert_policy_cloudsql_cpu_id" {
  description = "ID of the Cloud SQL CPU alert policy"
  value       = google_monitoring_alert_policy.cloudsql_cpu.name
}

output "alert_policy_cloudsql_connections_id" {
  description = "ID of the Cloud SQL connections alert policy"
  value       = google_monitoring_alert_policy.cloudsql_connections.name
}

output "alert_policy_cloudsql_backup_failure_id" {
  description = "ID of the Cloud SQL automated backup failure alert policy"
  value       = google_monitoring_alert_policy.cloudsql_backup_failure.name
}

output "alert_policy_cloudsql_backup_recency_id" {
  description = "ID of the Cloud SQL backup recency alert policy"
  value       = google_monitoring_alert_policy.cloudsql_backup_recency.name
}

output "alert_policy_uptime_failure_id" {
  description = "ID of the uptime failure alert policy"
  value       = google_monitoring_alert_policy.uptime_failure.name
}

# Application alerts
output "alert_policy_error_rate_id" {
  description = "ID of the 5xx error rate alert policy"
  value       = google_monitoring_alert_policy.error_rate_5xx.name
}

output "alert_policy_go_goroutines_id" {
  description = "ID of the high Go goroutine count alert policy"
  value       = google_monitoring_alert_policy.go_goroutines.name
}

# App synthetic latency and request availability are covered by SLOs.

# GKE alerts
output "alert_policy_node_memory_id" {
  description = "ID of the node memory pressure alert policy"
  value       = google_monitoring_alert_policy.node_memory_pressure.name
}

# pods_pending, node_not_ready, hpa_at_max alerts removed (not available on GKE Autopilot)

# Cloud SQL alerts (additional)
output "alert_policy_cloudsql_disk_id" {
  description = "ID of the Cloud SQL disk usage alert policy"
  value       = google_monitoring_alert_policy.cloudsql_disk.name
}

output "alert_policy_cloudsql_replication_lag_id" {
  description = "ID of the Cloud SQL replication lag alert policy"
  value       = google_monitoring_alert_policy.cloudsql_replication_lag.name
}

output "alert_policy_cloudsql_connection_exhaustion_id" {
  description = "ID of the Cloud SQL connection exhaustion alert policy"
  value       = google_monitoring_alert_policy.cloudsql_connection_exhaustion.name
}

output "alert_policy_cloudsql_slow_queries_id" {
  description = "ID of the Cloud SQL slow queries alert policy"
  value       = google_monitoring_alert_policy.cloudsql_slow_queries.name
}

output "alert_policy_cloudsql_lock_waits_id" {
  description = "ID of the Cloud SQL lock waits alert policy"
  value       = google_monitoring_alert_policy.cloudsql_lock_waits.name
}

output "alert_policy_cloudsql_disk_read_iops_id" {
  description = "ID of the Cloud SQL disk read IOPS alert policy"
  value       = google_monitoring_alert_policy.cloudsql_disk_read_iops.name
}

# Temporal alerts
output "alert_policy_temporal_schedule_latency_id" {
  description = "ID of the Temporal schedule latency alert policy"
  value       = google_monitoring_alert_policy.temporal_schedule_latency.name
}

output "alert_policy_temporal_workflow_failures_id" {
  description = "ID of the Temporal workflow failures alert policy"
  value       = google_monitoring_alert_policy.temporal_workflow_failures.name
}

output "alert_policy_temporal_task_backlog_id" {
  description = "ID of the Temporal task backlog alert policy"
  value       = google_monitoring_alert_policy.temporal_task_backlog.name
}

# Security alerts
output "alert_policy_iam_changes_id" {
  description = "ID of the IAM changes alert policy"
  value       = module.change_alerts.policies["iam_changes"].name
}

output "alert_policy_firewall_changes_id" {
  description = "ID of the firewall changes alert policy"
  value       = module.change_alerts.policies["firewall_changes"].name
}

output "alert_policy_auth_failure_spike_id" {
  description = "ID of the authentication failure spike alert policy"
  value       = google_monitoring_alert_policy.auth_failure_spike.name
}

# GKE security bulletins
output "alert_policy_gke_upgrade_notification_id" {
  description = "ID of the GKE security bulletin alert policy"
  value       = length(google_monitoring_alert_policy.gke_upgrade_notification) > 0 ? google_monitoring_alert_policy.gke_upgrade_notification[0].name : null
}

################################################################################
# LOG-BASED METRICS
################################################################################

output "log_metric_auth_failures_name" {
  description = "Name of the authentication failures log metric"
  value       = google_logging_metric.auth_failures.name
}

output "log_metric_http_5xx_errors_name" {
  description = "Name of the HTTP 5xx errors log metric"
  value       = google_logging_metric.http_5xx_errors.name
}

# http_requests and http_latency log metric outputs removed (use GMP Prometheus metrics)

output "log_metric_iam_changes_name" {
  description = "Name of the IAM changes log metric"
  value       = google_logging_metric.iam_changes.name
}

output "log_metric_firewall_changes_name" {
  description = "Name of the firewall changes log metric"
  value       = google_logging_metric.firewall_changes.name
}

################################################################################
# SUMMARY
################################################################################

output "alert_categories" {
  description = "Summary of alert categories"
  value = {
    application    = ["error_rate_5xx", "go_goroutines", "app_error_logs", "app_availability_slo_burn", "app_latency_slo_burn"]
    feed_notifier  = ["feed_notifier_5xx", "feed_notifier_latency", "feed_notifier_error_logs", "feed_notifier_uptime"]
    vertex_ai      = ["vertex_ai_request_errors", "vertex_ai_throttling", "vertex_ai_latency", "ti_bot_batch_job_failures"]
    gke            = ["unexpected_restart", "pod_crash_loop", "node_memory_pressure", "hpa_scaling", "node_scaling", "pod_oom_kill", "pod_eviction", "image_pull_failure", "volume_mount_failure", "failed_scheduling", "k8s_cluster_warnings", "gke_upgrade_notification"]
    cloudsql       = ["cloudsql_cpu", "cloudsql_connections", "cloudsql_backup_failure", "cloudsql_backup_recency", "cloudsql_disk", "cloudsql_replication_lag", "cloudsql_connection_exhaustion", "cloudsql_slow_queries", "cloudsql_lock_waits", "cloudsql_disk_read_iops"]
    temporal       = ["temporal_schedule_latency", "temporal_workflow_failures", "temporal_task_backlog", "temporal_error_logs"]
    security       = ["audit_access_denied", "binary_auth_denial", "k8s_forbidden_access", "pod_exec", "iam_changes", "firewall_changes", "audit_config_changes", "project_ownership_changes", "custom_role_changes", "vpc_network_changes", "vpc_route_changes", "sql_config_changes", "bucket_permission_changes", "compute_config_changes", "auth_failure_spike"]
    business       = ["company_created", "siem_connected"]
    uptime         = ["uptime_failure"]
    service_health = ["service_health_new_incident"]
  }
}
