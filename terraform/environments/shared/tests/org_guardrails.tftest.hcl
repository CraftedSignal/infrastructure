mock_provider "google" {
  override_during = plan
}
mock_provider "time" {}

variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"

  operator_access_cidrs      = ["198.51.100.10/32"]
  project_id                 = "craftedsignal-shared"
  org_id                     = "123456789012"
  billing_account            = "ABCDEF-123456-ABCDEF"
  prod_project_id            = "craftedsignal-prod"
  enable_billing_export_view = false
}

run "eu_and_private_backend_baseline_applies_to_future_projects" {
  command = plan

  plan_options {
    target = [
      google_org_policy_policy.org_security_boolean,
      google_org_policy_policy.org_resource_locations,
      google_org_policy_policy.org_vm_external_ip,
      google_org_policy_policy.org_cloud_run_ingress,
      google_org_policy_policy.org_load_balancer_types,
      google_org_policy_policy.org_allowed_policy_member_domains,
    ]
  }

  assert {
    condition = alltrue([
      google_org_policy_policy.org_resource_locations.parent == "organizations/123456789012",
      toset(google_org_policy_policy.org_resource_locations.spec[0].rules[0].values[0].allowed_values) == toset(["in:eu-locations"]),
      google_org_policy_policy.org_allowed_policy_member_domains.name == "organizations/123456789012/policies/iam.allowedPolicyMemberDomains",
      toset(google_org_policy_policy.org_allowed_policy_member_domains.spec[0].rules[0].values[0].allowed_values) == toset(["C01hqdqol", "C04flpe7r"]),
    ])
    error_message = "The organization must preserve both approved customer domains and allow EU locations, excluding broad Europe and global replication."
  }

  assert {
    condition = alltrue([
      for constraint in [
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
        ] : (
        google_org_policy_policy.org_security_boolean[constraint].name == "organizations/123456789012/policies/${constraint}" &&
        google_org_policy_policy.org_security_boolean[constraint].spec[0].rules[0].enforce == "TRUE"
      )
    ])
    error_message = "Every organization backend and identity restriction must be enforced at the root."
  }

  assert {
    condition = alltrue([
      google_org_policy_policy.org_vm_external_ip.spec[0].rules[0].deny_all == "TRUE",
      toset(google_org_policy_policy.org_cloud_run_ingress.spec[0].rules[0].values[0].allowed_values) == toset([
        "internal",
        "internal-and-cloud-load-balancing",
      ]),
      toset(google_org_policy_policy.org_load_balancer_types.spec[0].rules[0].values[0].allowed_values) == toset([
        "in:INTERNAL",
        "EXTERNAL_HTTP_HTTPS",
        "GLOBAL_EXTERNAL_MANAGED_HTTP_HTTPS",
      ]),
    ])
    error_message = "Backends must stay private while preserving the existing GKE and Run HTTP(S) edges and internal load balancers."
  }
}

run "services_require_project_specific_approval" {
  command = plan

  variables {
    enforce_resource_service_allowlists = true
  }

  plan_options {
    target = [
      google_org_policy_policy.project_approved_resource_services,
    ]
  }

  assert {
    condition = alltrue([
      for project, policy in google_org_policy_policy.project_approved_resource_services : (
        policy.name == "projects/${project}/policies/gcp.restrictServiceUsage" &&
        !policy.spec[0].inherit_from_parent &&
        length(policy.spec[0].rules[0].values[0].allowed_values) > 0 &&
        !contains(policy.spec[0].rules[0].values[0].allowed_values, "cloudbuild.googleapis.com") &&
        !contains(policy.spec[0].rules[0].values[0].allowed_values, "cloudfunctions.googleapis.com") &&
        !contains(policy.spec[0].rules[0].values[0].allowed_values, "clouddeploy.googleapis.com")
      )
    ])
    error_message = "Project allowlists must replace the parent and must not permit retired Cloud Build / Functions / Deploy services."
  }

  assert {
    condition = alltrue([
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "compute.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "container.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "containerfilesystem.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "networkconnectivity.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "aiplatform.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "generativelanguage.googleapis.com"),
      !contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-prod"].spec[0].rules[0].values[0].allowed_values, "bigquery.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "bigquery.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "bigquerydatatransfer.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "artifactregistry.googleapis.com"),
      contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "containerfilesystem.googleapis.com"),
      !contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "compute.googleapis.com"),
      !contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "run.googleapis.com"),
      !contains(google_org_policy_policy.project_approved_resource_services["craftedsignal-shared"].spec[0].rules[0].values[0].allowed_values, "aiplatform.googleapis.com"),
    ])
    error_message = "GKE image streaming and billing dependencies must be approved without opening general Compute, Run, or Vertex access in shared."
  }

  assert {
    condition = toset(keys(google_org_policy_policy.project_approved_resource_services)) == toset([
      "craftedsignal-prod",
      "craftedsignal-shared",
    ])
    error_message = "Runtime restrictions must cover exactly the two audited, Terraform-managed projects."
  }
}

run "project_service_allowlists_are_observed_by_default" {
  command = plan

  plan_options {
    target = [google_org_policy_policy.project_approved_resource_services]
  }

  assert {
    condition = alltrue([
      for policy in google_org_policy_policy.project_approved_resource_services : (
        toset(policy.spec[0].rules[0].values[0].denied_values) == toset([
          "cloudbuild.googleapis.com", "cloudfunctions.googleapis.com", "clouddeploy.googleapis.com",
        ]) &&
        length(policy.dry_run_spec[0].rules[0].values[0].allowed_values) > 0
      )
    ])
    error_message = "Preserve the live retired-service denylist while observing the proposed allowlist before enforcement."
  }
}

run "retired_platforms_remain_blocked_in_observation_mode" {
  command = plan

  variables {
    enforce_resource_service_allowlists = false
  }

  plan_options {
    target = [google_org_policy_policy.project_approved_resource_services]
  }

  assert {
    condition = alltrue([
      for policy in google_org_policy_policy.project_approved_resource_services : (
        toset(policy.spec[0].rules[0].values[0].denied_values) == toset([
          "cloudbuild.googleapis.com",
          "cloudfunctions.googleapis.com",
          "clouddeploy.googleapis.com",
        ]) &&
        try(length(policy.spec[0].rules[0].values[0].allowed_values), 0) == 0 &&
        !policy.dry_run_spec[0].inherit_from_parent &&
        length(policy.dry_run_spec[0].rules[0].values[0].allowed_values) > 0 &&
        !contains(policy.dry_run_spec[0].rules[0].values[0].allowed_values, "cloudbuild.googleapis.com") &&
        !contains(policy.dry_run_spec[0].rules[0].values[0].allowed_values, "cloudfunctions.googleapis.com")
      )
    ])
    error_message = "Retired platforms must be blocked immediately while the wider target allowlists are observed."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
