# Alerts on audited changes to the shared project, from the module that also
# serves production.
#
# These nine are the project's hand-made policies from February. Terraform
# adopted them in place on 2026-12-23, so each kept its identifier and history.
# Before that each was a threshold on a log metric: one change opened an
# incident that stayed open for up to seven days and hid every later change,
# and the notification named neither the actor nor the resource. The log
# metrics they used (`<key>_shared`) are left as they are.
#
# The project never had the tenth alert, on IAM policy changes.
module "change_alerts" {
  source      = "../../modules/change-alerts"
  project_id  = var.project_id
  environment = "shared"
  alerts = [
    "audit_config_changes",
    "bucket_permission_changes",
    "compute_config_changes",
    "custom_role_changes",
    "firewall_changes",
    "project_ownership_changes",
    "sql_config_changes",
    "vpc_network_changes",
    "vpc_route_changes",
  ]
  notification_channels          = [data.google_monitoring_notification_channel.shared_alerts.name]
  critical_notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]
}
