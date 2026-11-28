mock_provider "google" {}

variables {
  project_id                    = "craftedsignal-test"
  project_number                = "123456789012"
  region                        = "europe-west1"
  environment                   = "prod"
  workload_identity_pool_name   = "projects/123456789012/locations/global/workloadIdentityPools/github-actions"
  allowed_policy_member_domains = ["C0123456789"]
}

run "public_edges_cannot_bypass_the_load_balancer" {
  command = plan

  plan_options {
    target = [
      google_project_organization_policy.cloud_run_ingress,
      google_project_organization_policy.sql_restrict_public_ip,
      google_project_organization_policy.sql_restrict_authorized_networks,
      google_project_organization_policy.vm_external_ip,
      google_project_organization_policy.disable_external_ipv6,
      google_project_organization_policy.public_access_prevention,
    ]
  }

  assert {
    condition = alltrue([
      google_project_organization_policy.cloud_run_ingress.constraint == "run.allowedIngress",
      toset(google_project_organization_policy.cloud_run_ingress.list_policy[0].allow[0].values) == toset([
        "internal",
        "internal-and-cloud-load-balancing",
      ]),
    ])
    error_message = "Run must allow internal clients and reviewed Application LBs while prohibiting direct public ingress."
  }

  assert {
    condition = alltrue([
      google_project_organization_policy.sql_restrict_public_ip.constraint == "sql.restrictPublicIp",
      google_project_organization_policy.sql_restrict_public_ip.boolean_policy[0].enforced,
      google_project_organization_policy.sql_restrict_authorized_networks.constraint == "sql.restrictAuthorizedNetworks",
      google_project_organization_policy.sql_restrict_authorized_networks.boolean_policy[0].enforced,
      google_project_organization_policy.vm_external_ip.list_policy[0].deny[0].all,
      google_project_organization_policy.disable_external_ipv6.constraint == "compute.disableVpcExternalIpv6",
      google_project_organization_policy.disable_external_ipv6.boolean_policy[0].enforced,
      google_project_organization_policy.public_access_prevention.boolean_policy[0].enforced,
    ])
    error_message = "Public access to SQL, VM backends and buckets must remain prohibited."
  }
}
