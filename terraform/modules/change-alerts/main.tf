# Alerts on audited changes to a project (the CIS logging and monitoring
# controls): IAM, ownership, custom roles, audit configuration, firewall, VPC,
# routes, Cloud SQL, buckets and Compute Engine.
#
# Every alert is a log match, so each change raises its own notification and
# names who did what to which resource. A threshold on a log metric cannot do
# that: one change opens an incident that hides every later change until it
# closes, and its notification carries no actor.
locals {
  alerts = {
    # Any IAM modification should be reviewed for unauthorized access. Google's
    # system identities (service-agent-manager@system.gserviceaccount.com granting
    # service agents their roles) are left out: those grants aren't ours to review.
    iam_changes = {
      title     = "IAM Policy Changes"
      condition = "IAM policy modification detected"
      heading   = "IAM Policy Change Alert"
      severity  = "High"
      critical  = true
      filter    = <<-EOT
        protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"
        AND (
          protoPayload.methodName="SetIamPolicy"
          OR protoPayload.methodName="SetIAMPolicy"
          OR protoPayload.methodName=~"SetIamPolicy$"
          OR protoPayload.methodName=~"SetIAMPolicy$"
        )
        AND NOT protoPayload.authenticationInfo.principalEmail=~"@system[.]gserviceaccount[.]com$"
      EOT
      steps = [
        "Verify the actor and change were authorized",
        "If unauthorized, investigate potential compromise",
        "Consider reverting unauthorized changes immediately",
      ]
    }

    # Network security changes should be audited
    firewall_changes = {
      title     = "Firewall Rule Changes"
      condition = "Firewall rule modification detected"
      heading   = "Firewall Rule Change Alert"
      severity  = "High"
      critical  = true
      filter    = <<-EOT
        resource.type="gce_firewall_rule"
        AND (
          protoPayload.methodName:"compute.firewalls.patch"
          OR protoPayload.methodName:"compute.firewalls.insert"
          OR protoPayload.methodName:"compute.firewalls.delete"
        )
      EOT
      steps = [
        "Verify the change was authorized",
        "Check if any new ports were exposed to the internet",
        "Revert unauthorized changes immediately",
      ]
    }

    # CIS 2.1 - Changes to audit logging configuration should be reviewed
    audit_config_changes = {
      title     = "Audit Config Changes"
      condition = "Audit configuration modification detected"
      heading   = "Audit Configuration Change Alert"
      severity  = "High"
      critical  = true
      filter    = "protoPayload.methodName=\"SetIamPolicy\" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*"
      steps = [
        "Verify the change was authorized",
        "Ensure audit logging is still comprehensive",
      ]
    }

    # CIS 2.4 - Project owner changes should be closely monitored
    project_ownership_changes = {
      title     = "Project Ownership Changes"
      condition = "Project ownership modification detected"
      heading   = "Project Ownership Change Alert"
      severity  = "Critical"
      critical  = true
      filter    = <<-EOT
        (protoPayload.serviceName="cloudresourcemanager.googleapis.com")
        AND (
          ProjectOwnership OR projectOwnerInvitee
          OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
          OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
        )
      EOT
      steps = [
        "Verify the change was authorized by an existing owner",
        "If unauthorized, revoke access immediately",
        "Review audit logs for other suspicious activity by the actor",
      ]
    }

    # CIS 2.6 - Custom IAM role modifications should be audited
    custom_role_changes = {
      title     = "Custom Role Changes"
      condition = "Custom IAM role modification detected"
      heading   = "Custom Role Change Alert"
      severity  = "High"
      critical  = true
      filter    = <<-EOT
        resource.type="iam_role"
        AND (
          protoPayload.methodName="google.iam.admin.v1.CreateRole"
          OR protoPayload.methodName="google.iam.admin.v1.DeleteRole"
          OR protoPayload.methodName="google.iam.admin.v1.UpdateRole"
        )
      EOT
      steps = [
        "Review the permissions included in the role",
        "Verify the change was authorized",
        "Check for overly permissive roles",
      ]
    }

    # CIS 2.9 - Network changes can expose infrastructure
    vpc_network_changes = {
      title     = "VPC Network Changes"
      condition = "VPC network modification detected"
      heading   = "VPC Network Change Alert"
      severity  = "High"
      critical  = false
      filter    = <<-EOT
        resource.type="gce_network"
        AND (
          protoPayload.methodName:"compute.networks.insert"
          OR protoPayload.methodName:"compute.networks.patch"
          OR protoPayload.methodName:"compute.networks.delete"
          OR protoPayload.methodName:"compute.networks.removePeering"
          OR protoPayload.methodName:"compute.networks.addPeering"
        )
      EOT
      steps = [
        "Check for new peering connections to unknown networks",
        "Verify the change was authorized and matches Terraform state",
        "Review network topology for unintended exposure",
      ]
    }

    # CIS 2.8 - Route changes can redirect traffic
    vpc_route_changes = {
      title     = "VPC Route Changes"
      condition = "VPC route modification detected"
      heading   = "VPC Route Change Alert"
      severity  = "High"
      critical  = false
      filter    = <<-EOT
        resource.type="gce_route"
        AND (
          protoPayload.methodName:"compute.routes.delete"
          OR protoPayload.methodName:"compute.routes.insert"
        )
      EOT
      steps = [
        "Verify the route change was authorized",
        "Check for routes that redirect traffic to unexpected destinations",
        "Ensure the change matches Terraform state",
      ]
    }

    # CIS 2.11 - SQL config changes may weaken security posture
    sql_config_changes = {
      title     = "Cloud SQL Config Changes"
      condition = "Cloud SQL configuration modification detected"
      heading   = "Cloud SQL Configuration Change Alert"
      severity  = "High"
      critical  = false
      filter    = "protoPayload.methodName=\"cloudsql.instances.update\""
      steps = [
        "Check if SSL, backup, or network settings were weakened",
        "Verify the change was authorized and matches Terraform state",
        "Review database flags for security-relevant changes",
      ]
    }

    # CIS 2.10 - Storage permission changes may expose sensitive data
    bucket_permission_changes = {
      title     = "Bucket Permission Changes"
      condition = "Bucket IAM permission modification detected"
      heading   = "Bucket Permission Change Alert"
      severity  = "High"
      critical  = true
      filter    = "resource.type=\"gcs_bucket\" AND protoPayload.methodName=\"storage.setIamPermissions\""
      steps = [
        "Check if public access was granted (allUsers, allAuthenticatedUsers)",
        "Verify the change was authorized",
        "Review bucket contents for sensitive data exposure risk",
      ]
    }

    # CIS 2.12 - Compute instance changes should be audited
    compute_config_changes = {
      title     = "Compute Engine Config Changes"
      condition = "Compute Engine configuration modification detected"
      heading   = "Compute Engine Configuration Change Alert"
      severity  = "Medium"
      critical  = false
      filter    = <<-EOT
        resource.type="gce_instance"
        AND (
          protoPayload.methodName:"compute.instances.insert"
          OR protoPayload.methodName:"compute.instances.delete"
          OR protoPayload.methodName:"compute.instances.setMachineType"
          OR protoPayload.methodName:"compute.instances.start"
          OR protoPayload.methodName:"compute.instances.stop"
        )
        AND NOT protoPayload.authenticationInfo.principalEmail=~"container-engine-robot"
        AND NOT (
          protoPayload.methodName="v1.compute.instances.insert"
          AND protoPayload.authenticationInfo.principalEmail="cloud-kubernetes-cluster-server@system.gserviceaccount.com"
          AND protoPayload.metadata.isKubernetesControlPlaneVM="true"
          AND protoPayload.metadata.parentResource.parentResourceType="gke_cluster"
        )
      EOT
      steps = [
        "Verify the change was authorized",
        "Check if the change matches Terraform state",
      ]
    }
  }

  selected = coalesce(var.alerts, toset(keys(local.alerts)))
}

resource "google_monitoring_alert_policy" "change" {
  for_each     = { for key, alert in local.alerts : key => alert if contains(local.selected, key) }
  display_name = "${each.value.title} (${var.environment})"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = each.value.condition
    condition_matched_log {
      filter = each.value.filter

      label_extractors = {
        "actor"    = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
        "method"   = "EXTRACT(protoPayload.methodName)"
        "resource" = "EXTRACT(protoPayload.resourceName)"
      }
    }
  }

  notification_channels = each.value.critical ? var.critical_notification_channels : var.notification_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "86400s" # 24 hours - security alerts need human review

    notification_rate_limit {
      period = "300s"
    }
  }

  documentation {
    content   = <<-EOT
      ## ${each.value.heading}

      **Environment:** ${var.environment}
      **Severity:** ${each.value.severity} (Security)

      **Actor:** $${log.extracted_label.actor}
      **Method:** $${log.extracted_label.method}
      **Resource:** $${log.extracted_label.resource}

      ### Investigation Steps
      ${join("\n", [for index, step in each.value.steps : "${index + 1}. ${step}"])}
    EOT
    mime_type = "text/markdown"
  }
}
