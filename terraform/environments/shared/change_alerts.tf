# Alerts on audited changes to the shared project, from the module that also
# serves production.
#
# Until this file the project had nine hand-made policies from February that
# Terraform did not know. Each was a threshold on a log metric: one change
# opened an incident that stayed open for up to seven days and hid every later
# change, and the notification named neither the actor nor the resource.
#
# They are adopted, not replaced. The import keeps each policy's identity and
# history, the first apply rewrites it in place, and the plan deletes nothing.
# The log metrics they used (`<key>_shared`) are left as they are.
locals {
  legacy_change_alert_policy_ids = {
    audit_config_changes      = "5567609176287055544"
    bucket_permission_changes = "4460680469254141474"
    compute_config_changes    = "3672192203049649815"
    custom_role_changes       = "2449296617099221967"
    firewall_changes          = "7084170477532268626"
    project_ownership_changes = "6294901684815481218"
    sql_config_changes        = "7609354767836862658"
    vpc_network_changes       = "10832473517676128678"
    vpc_route_changes         = "1244869639727131636"
  }
}

module "change_alerts" {
  source                         = "../../modules/change-alerts"
  project_id                     = var.project_id
  environment                    = "shared"
  alerts                         = keys(local.legacy_change_alert_policy_ids)
  notification_channels          = [data.google_monitoring_notification_channel.shared_alerts.name]
  critical_notification_channels = [data.google_monitoring_notification_channel.shared_alerts.name]
}

# A mock provider cannot import, so the tests of this directory run with
# TF_VAR_adopt_legacy_change_alerts=false. Every real plan keeps the default.
variable "adopt_legacy_change_alerts" {
  description = "Import the nine hand-made change alert policies instead of creating new ones. Only mock-based tests turn this off."
  type        = bool
  default     = true
}

import {
  for_each = var.adopt_legacy_change_alerts ? local.legacy_change_alert_policy_ids : {}
  to       = module.change_alerts.google_monitoring_alert_policy.change[each.key]
  id       = "projects/${var.project_id}/alertPolicies/${each.value}"
}
