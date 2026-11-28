# Organization-wide baseline. Production keeps its existing, narrower Belgium
# + EU multi-region project policy and the GKE service-account IAM exception.
# These resources do not take ownership of the Google-provisioned identity and
# uniform-bucket-access policies already present at the organization root.
locals {
  org_security_boolean_constraints = toset([
    "compute.disableNestedVirtualization",
    "compute.disableSerialPortAccess",
    "compute.disableVpcExternalIpv6",
    "compute.requireOsLogin",
    "compute.requireShieldedVm",
    "compute.skipDefaultNetworkCreation",
    "iam.disableAuditLoggingExemption",
    "sql.restrictAuthorizedNetworks",
    "sql.restrictPublicIp",
    "storage.publicAccessPrevention",
  ])
}

resource "google_org_policy_policy" "org_security_boolean" {
  for_each = local.org_security_boolean_constraints

  name   = "organizations/${var.org_id}/policies/${each.value}"
  parent = "organizations/${var.org_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }

  depends_on = [google_project_service.orgpolicy]
}

resource "google_org_policy_policy" "org_resource_locations" {
  name   = "organizations/${var.org_id}/policies/gcp.resourceLocations"
  parent = "organizations/${var.org_id}"

  spec {
    rules {
      values {
        # The EU group excludes UK / Switzerland and includes EU multi-regions.
        # Do not add global: new secrets must use user-managed EU replication.
        allowed_values = ["in:eu-locations"]
      }
    }
  }

  depends_on = [google_project_service.orgpolicy]
}

resource "google_org_policy_policy" "org_vm_external_ip" {
  name   = "organizations/${var.org_id}/policies/compute.vmExternalIpAccess"
  parent = "organizations/${var.org_id}"

  spec {
    rules {
      deny_all = "TRUE"
    }
  }

  depends_on = [google_project_service.orgpolicy]
}

resource "google_org_policy_policy" "org_cloud_run_ingress" {
  name   = "organizations/${var.org_id}/policies/run.allowedIngress"
  parent = "organizations/${var.org_id}"

  spec {
    rules {
      values {
        allowed_values = ["internal", "internal-and-cloud-load-balancing"]
      }
    }
  }

  depends_on = [google_project_service.orgpolicy]
}

resource "google_org_policy_policy" "org_load_balancer_types" {
  name   = "organizations/${var.org_id}/policies/compute.restrictLoadBalancerCreationForTypes"
  parent = "organizations/${var.org_id}"

  spec {
    rules {
      values {
        # Preserve GKE's classic ingress and the Run global external managed
        # Application LBs. Block new public TCP/UDP and proxy-network LBs.
        allowed_values = [
          "in:INTERNAL",
          "EXTERNAL_HTTP_HTTPS",
          "GLOBAL_EXTERNAL_MANAGED_HTTP_HTTPS",
        ]
      }
    }
  }

  depends_on = [google_project_service.orgpolicy]
}
