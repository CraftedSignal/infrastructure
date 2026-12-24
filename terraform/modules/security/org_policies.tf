# gcp-infrastructure/terraform/modules/security/org_policies.tf

# --- Identity & Access ---

# Disable service account key creation (use Workload Identity instead)
resource "google_project_organization_policy" "disable_sa_key_creation" {
  project    = var.project_id
  constraint = "iam.disableServiceAccountKeyCreation"

  boolean_policy {
    enforced = true
  }
}

# Restrict IAM policy members to allowed Cloud Identity domains / organizations.
# Using google_org_policy_policy (V2 API) because this constraint has been set
# via Organization Policy V2 in the console and the V1 resource can no longer
# modify it.
resource "google_org_policy_policy" "allowed_policy_member_domains" {
  name   = "projects/${var.project_id}/policies/iam.allowedPolicyMemberDomains"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      # Permanent legacy override only after the modern guards have propagated.
      allow_all = local.budget_drs_migrated ? "TRUE" : null
      dynamic "values" {
        for_each = local.budget_drs_migrated ? [] : [var.allowed_policy_member_domains]
        content { allowed_values = values.value }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = local.budget_drs_migrated ? timecmp(plantimestamp(), var.budget_publisher_drs.migration_evidence.verified_at) >= 0 : true
      error_message = "A future verification record cannot authorize the legacy DRS transition."
    }
    precondition {
      condition     = local.budget_publisher_verified ? timecmp(plantimestamp(), var.budget_publisher_drs.publisher_evidence.verified_at) >= 0 : true
      error_message = "A future legacy-override verification cannot authorize the budget publisher."
    }
  }
  depends_on = [google_org_policy_policy.budget_allowed_members]
}

# --- Compute / GKE ---

# Require shielded VMs
resource "google_project_organization_policy" "require_shielded_vm" {
  project    = var.project_id
  constraint = "compute.requireShieldedVm"

  boolean_policy {
    enforced = true
  }
}

# Disable external IPs on VMs
resource "google_project_organization_policy" "vm_external_ip" {
  project    = var.project_id
  constraint = "compute.vmExternalIpAccess"

  list_policy {
    deny {
      all = true
    }
  }
}

# vmExternalIpAccess covers IPv4 only. Prevent external IPv6 subnets from
# creating another path to public VM backends while permitting internal IPv6.
resource "google_project_organization_policy" "disable_external_ipv6" {
  project    = var.project_id
  constraint = "compute.disableVpcExternalIpv6"

  boolean_policy {
    enforced = true
  }
}

# Skip default network creation on new projects
resource "google_project_organization_policy" "skip_default_network" {
  project    = var.project_id
  constraint = "compute.skipDefaultNetworkCreation"

  boolean_policy {
    enforced = true
  }
}

# Disable serial port access on VMs
resource "google_project_organization_policy" "disable_serial_port_access" {
  project    = var.project_id
  constraint = "compute.disableSerialPortAccess"

  boolean_policy {
    enforced = true
  }
}

# Disable nested virtualization
resource "google_project_organization_policy" "disable_nested_virtualization" {
  project    = var.project_id
  constraint = "compute.disableNestedVirtualization"

  boolean_policy {
    enforced = true
  }
}

# Require OS Login for SSH access
resource "google_project_organization_policy" "require_os_login" {
  project    = var.project_id
  constraint = "compute.requireOsLogin"

  boolean_policy {
    enforced = true
  }
}

# --- Storage ---

# Restrict public IP on Cloud SQL
resource "google_project_organization_policy" "sql_restrict_public_ip" {
  project    = var.project_id
  constraint = "sql.restrictPublicIp"

  boolean_policy {
    enforced = true
  }
}

# Private SQL connections use IAM authentication / the Auth Proxy. Never allow
# an authorized-network entry to turn a future instance into a public backend.
resource "google_project_organization_policy" "sql_restrict_authorized_networks" {
  project    = var.project_id
  constraint = "sql.restrictAuthorizedNetworks"

  boolean_policy {
    enforced = true
  }
}

# Public HTTP entry points terminate at the reviewed Application Load Balancer
# and Cloud Armor; the run.app endpoint must not bypass those controls.
resource "google_project_organization_policy" "cloud_run_ingress" {
  project    = var.project_id
  constraint = "run.allowedIngress"

  list_policy {
    allow {
      values = ["internal", "internal-and-cloud-load-balancing"]
    }
  }
}

# Enforce uniform bucket-level access
resource "google_project_organization_policy" "uniform_bucket_access" {
  project    = var.project_id
  constraint = "storage.uniformBucketLevelAccess"

  boolean_policy {
    enforced = true
  }
}

# Prevent public access to storage buckets
resource "google_project_organization_policy" "public_access_prevention" {
  project    = var.project_id
  constraint = "storage.publicAccessPrevention"

  boolean_policy {
    enforced = true
  }
}

# --- Location ---

# Restrict resources to EU regions only
resource "google_project_organization_policy" "resource_locations" {
  project    = var.project_id
  constraint = "gcp.resourceLocations"

  list_policy {
    allow {
      values = var.allowed_resource_locations
    }
  }
}
