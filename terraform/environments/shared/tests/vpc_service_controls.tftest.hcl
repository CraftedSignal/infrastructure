mock_provider "google" {
  override_during = plan

  # WIF ingress identities depend on this computed provider name. Keep it
  # known during the mocked plan so the exact identity allowlist is testable.
  override_resource {
    target = google_iam_workload_identity_pool.github
    values = {
      name = "projects/671785339580/locations/global/workloadIdentityPools/github-actions"
    }
  }

  override_resource {
    target = google_service_account.kms_publish
    values = {
      email = "sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_access_context_manager_access_policy" {
    defaults = {
      name = "123456789"
    }
  }

}

mock_provider "time" {
  override_during = plan
}

variables {
  enable_downloads               = true
  downloads_github_repository_id = "1000000001"
  github_repository_ids = {
    "CraftedSignal/infrastructure"  = "1155322151"
    "CraftedSignal/error-reporting" = "1314699464"
    "CraftedSignal/platform"        = "1125331223"
    "CraftedSignal/downloads"       = "1000000001"
  }
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"

  project_id                 = "craftedsignal-shared"
  org_id                     = "123456789012"
  billing_account            = "ABCDEF-123456-ABCDEF"
  enable_billing_export_view = false
  operator_access_cidrs      = ["198.51.100.10/32"]
}

run "production_perimeter_is_enforced_by_default" {
  variables { feed_reader_runtime_identity_ready = true }

  command = plan
  plan_options {
    target = [google_access_context_manager_service_perimeter.craftedsignal]
  }
  assert {
    condition     = length(google_access_context_manager_service_perimeter.craftedsignal.status) == 1
    error_message = "Production and shared must have an enforced service perimeter by default."
  }
  assert {
    condition = (
      google_access_context_manager_service_perimeter.craftedsignal.status[0] == google_access_context_manager_service_perimeter.craftedsignal.spec[0] &&
      toset(google_access_context_manager_service_perimeter.craftedsignal.status[0].resources) == toset(["projects/589210153874", "projects/671785339580"]) &&
      toset(google_access_context_manager_service_perimeter.craftedsignal.status[0].restricted_services) == toset([
        "aiplatform.googleapis.com", "artifactregistry.googleapis.com", "cloudkms.googleapis.com", "container.googleapis.com",
        "iamcredentials.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com", "pubsub.googleapis.com",
        "secretmanager.googleapis.com", "sqladmin.googleapis.com", "storage.googleapis.com",
      ])
    )
    error_message = "Observation must mirror enforcement exactly, on only the two reviewed projects and eleven services."
  }
  assert {
    condition = alltrue([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      length(policy.ingress_from[0].identities) > 0 &&
      (policy.ingress_from[0].identity_type == null || policy.ingress_from[0].identity_type == "") &&
      !contains(policy.ingress_from[0].identities, "*") &&
      !contains(policy.ingress_to[0].resources, "*")
    ])
    error_message = "Ingress requires exact identities and project destinations, never public or identity/resource wildcards."
  }
  assert {
    condition = toset([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies : policy.title
      ]) == toset([
      "ti-bot-runtime", "worker-vertex", "kms-version-cleanup", "feed-notifier-signjwt",
      "human-operator", "terraform-prod", "terraform-prod-ar-policy-read", "terraform-prod-shared", "terraform-shared", "platform-release", "kms-publisher",
      "app-image-deploy", "gke-node-image-pull", "github-wif-platform", "github-wif-infrastructure", "cloudsql-backup-checker", "github-wif-cloudsql-backup-check",
      "runtime-security-inventory", "runtime-security-report-archive", "runtime-security-status", "github-wif-runtime-security", "github-wif-error-reporting",
      "error-reporting-release", "error-reporting-publish", "terraform-shared-prod-secrets",
      "github-wif-downloads", "downloads-release",
      "application-deployment", "bot-deployment", "bot-deployment-images", "ti-publisher",
      "github-wif-threat-feed-site", "threat-feed-site-publisher",
      "github-wif-threat-feed-release", "threat-feed-release-reader", "feed-reader-runtime",
    ])
    error_message = "The enforced perimeter must preserve every reviewed runtime, release, scanner and provisioning path."
  }
  assert {
    condition = alltrue([for configuration in [
      google_access_context_manager_service_perimeter.craftedsignal.status[0],
      google_access_context_manager_service_perimeter.craftedsignal.spec[0],
      ] : length([
        for policy in configuration.ingress_policies : policy
        if policy.title == "kms-publisher"
        ]) == 1 && alltrue([
        for policy in configuration.ingress_policies :
        length(policy.ingress_from[0].identities) == 1 &&
        toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com"]) &&
        (policy.ingress_from[0].identity_type == null || policy.ingress_from[0].identity_type == "") &&
        length(policy.ingress_from[0].sources) == 1 &&
        toset([for source in policy.ingress_from[0].sources : source.access_level]) == toset(["*"]) &&
        length(policy.ingress_to[0].resources) == 1 &&
        toset(policy.ingress_to[0].resources) == toset(["projects/671785339580"]) &&
        length(coalesce(policy.ingress_to[0].roles, [])) == 0 &&
        length(policy.ingress_to[0].operations) == 1 && alltrue([
          for operation in policy.ingress_to[0].operations :
          operation.service_name == "artifactregistry.googleapis.com" &&
          length(operation.method_selectors) == 2 &&
          toset([for selector in operation.method_selectors : selector.method]) == toset([
            "artifactregistry.googleapis.com/DockerRead", "artifactregistry.googleapis.com/DockerWrite",
            ]) && alltrue([
            for selector in operation.method_selectors : selector.permission == null || selector.permission == ""
          ])
        ])
        if policy.title == "kms-publisher"
        ]) && alltrue([
        for policy in configuration.ingress_policies :
        !contains(policy.ingress_from[0].identities, "serviceAccount:sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com")
        if policy.title != "kms-publisher"
    ])])
    error_message = "Both perimeter configurations must give only the KMS publisher identity one dedicated shared-project Artifact Registry DockerRead/DockerWrite rule, without roles, identity types, permission selectors or broader ingress references."
  }
  assert {
    condition = alltrue([for configuration in [
      google_access_context_manager_service_perimeter.craftedsignal.status[0],
      google_access_context_manager_service_perimeter.craftedsignal.spec[0],
      ] : one([
        for policy in configuration.ingress_policies :
        toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"]) &&
        (policy.ingress_from[0].identity_type == null || policy.ingress_from[0].identity_type == "") &&
        toset([for source in policy.ingress_from[0].sources : source.access_level]) == toset(["*"]) &&
        toset(policy.ingress_to[0].resources) == toset(["projects/589210153874"]) &&
        length(coalesce(policy.ingress_to[0].roles, [])) == 0 &&
        toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset([
          "artifactregistry.googleapis.com", "cloudkms.googleapis.com", "container.googleapis.com",
          "iamcredentials.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com",
          "pubsub.googleapis.com", "secretmanager.googleapis.com", "sqladmin.googleapis.com", "storage.googleapis.com",
          ]) && alltrue([
          for operation in policy.ingress_to[0].operations :
          operation.service_name == "artifactregistry.googleapis.com" ? (
            length(operation.method_selectors) == 3 &&
            toset([for selector in operation.method_selectors : selector.method]) == toset([
              "ArtifactRegistry.GetRepository", "ArtifactRegistry.SetIamPolicy", "ArtifactRegistry.UpdateRepository",
              ]) && alltrue([for selector in operation.method_selectors :
              selector.permission == null || selector.permission == ""
            ])
            ) : (
            length(operation.method_selectors) == 1 && alltrue([for selector in operation.method_selectors :
              selector.method == "*" &&
              (selector.permission == null || selector.permission == "")
            ])
          )
        ])
        if policy.title == "terraform-prod"
    ])])
    error_message = "Both perimeter configurations must preserve the production Terraform authority and nine existing operations, and allow only the supported GetRepository, SetIamPolicy and UpdateRepository methods in the original Artifact Registry operation."
  }
  assert {
    condition = alltrue([for configuration in [
      google_access_context_manager_service_perimeter.craftedsignal.status[0],
      google_access_context_manager_service_perimeter.craftedsignal.spec[0],
      ] : length([for policy in configuration.ingress_policies : policy if policy.title == "terraform-prod-ar-policy-read"]) == 1 && alltrue([
        for policy in configuration.ingress_policies :
        toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"]) &&
        (policy.ingress_from[0].identity_type == null || policy.ingress_from[0].identity_type == "") &&
        length(policy.ingress_from[0].sources) == 1 && alltrue([for source in policy.ingress_from[0].sources :
          source.access_level == "*" && (source.resource == null || source.resource == "") && length(source.psc_endpoint) == 0
        ]) &&
        toset(policy.ingress_to[0].resources) == toset(["projects/589210153874"]) &&
        length(policy.ingress_to[0].roles) == 1 && toset(policy.ingress_to[0].roles) == toset(["roles/artifactregistry.viewer"]) &&
        length(policy.ingress_to[0].operations) == 0
        if policy.title == "terraform-prod-ar-policy-read"
    ])])
    error_message = "Repository IAM-policy reads require only the predefined Viewer role filter, with no operations or IAM grant and the same exact production Terraform principal, project and source in enforcement and observation."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"]) &&
      toset(policy.ingress_to[0].resources) == toset(["projects/671785339580"]) &&
      toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset(["artifactregistry.googleapis.com", "storage.googleapis.com"]) &&
      alltrue([
        for operation in policy.ingress_to[0].operations :
        toset([for selector in operation.method_selectors : selector.method]) == (
          operation.service_name == "artifactregistry.googleapis.com" ? toset(["artifactregistry.googleapis.com/DockerRead"]) : toset([
            "google.storage.buckets.get", "google.storage.buckets.testIamPermissions",
            "google.storage.objects.create", "google.storage.objects.delete", "google.storage.objects.get",
            "google.storage.objects.list", "google.storage.objects.update",
          ])
          ) && alltrue([
            for selector in operation.method_selectors : selector.permission == null || selector.permission == ""
        ])
      ])
      if policy.title == "terraform-prod-shared"
    ])
    error_message = "Production repository metadata refresh must preserve the separate shared image-read and Terraform state methods."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      contains([for operation in policy.ingress_to[0].operations : operation.service_name], "pubsub.googleapis.com")
      if policy.title == "terraform-shared-prod-secrets"
    ])
    error_message = "The shared provisioner must continue managing production secret-rotation topics/subscriptions after enforcement."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"]) &&
      toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset(["container.googleapis.com", "artifactregistry.googleapis.com"])
      if policy.title == "runtime-security-inventory"
    ])
    error_message = "The read-only scanner gets only its inventory/image paths; its IAM and RBAC remain separate."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/attribute.workflow_ref/CraftedSignal/downloads/.github/workflows/release.yml@refs/heads/main"]) &&
      toset(policy.ingress_to[0].resources) == toset(["projects/671785339580"]) &&
      toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset(["iamcredentials.googleapis.com"])
      if policy.title == "github-wif-downloads"
    ])
    error_message = "Only the signed downloads release workflow on main may exchange for its release identity, and only in the shared project."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-downloads-release@craftedsignal-shared.iam.gserviceaccount.com"]) &&
      toset(policy.ingress_to[0].resources) == toset(["projects/671785339580"]) &&
      toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset(["artifactregistry.googleapis.com"]) &&
      toset(flatten([
        for operation in policy.ingress_to[0].operations : [for selector in operation.method_selectors : selector.method]
      ])) == toset(["artifactregistry.googleapis.com/DockerRead", "artifactregistry.googleapis.com/DockerWrite"])
      if policy.title == "downloads-release"
    ])
    error_message = "The downloads release identity gets only image read/write ingress in the shared project."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["serviceAccount:sa-cloudsql-backup-checker@${var.prod_project_id}.iam.gserviceaccount.com"]) &&
      toset(policy.ingress_to[0].resources) == toset(["projects/589210153874"]) &&
      anytrue([
        for operation in policy.ingress_to[0].operations :
        operation.service_name == "sqladmin.googleapis.com" && toset([for selector in operation.method_selectors : selector.method]) == toset(["*"])
      ]) &&
      anytrue([
        for operation in policy.ingress_to[0].operations :
        operation.service_name == "logging.googleapis.com" && toset([for selector in operation.method_selectors : selector.method]) == toset(["LoggingServiceV2.WriteLogEntries"])
      ])
      if policy.title == "cloudsql-backup-checker"
    ])
    error_message = "The checker service account gets only Cloud SQL Admin (method selectors are unsupported) and Logging write ingress in production."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/attribute.workflow_ref/${var.github_repo}/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"]) &&
      toset(policy.ingress_to[0].resources) == toset(["projects/589210153874"]) &&
      toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset(["iamcredentials.googleapis.com"]) &&
      toset(flatten([
        for operation in policy.ingress_to[0].operations : [for selector in operation.method_selectors : selector.method]
      ])) == toset(["*"])
      if policy.title == "github-wif-cloudsql-backup-check"
    ])
    error_message = "Only the scheduled backup-check workflow may exchange its WIF token for the production checker service account."
  }
  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset(["user:operator@reserved.example"]) &&
      toset([for source in policy.ingress_from[0].sources : source.access_level]) == toset(["accessPolicies/123456789/accessLevels/operator"])
      if policy.title == "human-operator"
    ])
    error_message = "Human ingress must remain tied to the operator's private network access level."
  }
  assert {
    condition = alltrue([
      length(google_access_context_manager_service_perimeter.craftedsignal.status[0].egress_policies) == 1,
      toset(google_access_context_manager_service_perimeter.craftedsignal.status[0].egress_policies[0].egress_to[0].resources) == toset(["projects/342927644502"]),
      google_access_context_manager_service_perimeter.craftedsignal.status[0].egress_policies[0].egress_to[0].operations[0].service_name == "artifactregistry.googleapis.com",
      toset([for selector in google_access_context_manager_service_perimeter.craftedsignal.status[0].egress_policies[0].egress_to[0].operations[0].method_selectors : selector.method]) == toset(["artifactregistry.googleapis.com/DockerRead"]),
    ])
    error_message = "Perimeter egress must permit only immutable GKE image reads from the reviewed cache project."
  }
}

run "dry_run_requires_an_explicit_recovery_choice" {
  command = plan
  variables {
    enforce_vpc_service_controls = false
  }
  plan_options {
    target = [google_access_context_manager_service_perimeter.craftedsignal]
  }
  assert {
    condition = (
      length(google_access_context_manager_service_perimeter.craftedsignal.status) == 0 &&
      google_access_context_manager_service_perimeter.craftedsignal.use_explicit_dry_run_spec &&
      length(google_access_context_manager_service_perimeter.craftedsignal.spec[0].restricted_services) == 11
    )
    error_message = "An explicit observation/recovery stage must retain the full candidate boundary."
  }
}

run "organization_audit_sink_writer_has_only_logging_write_ingress" {
  command = plan

  variables {
    state_audit_organization_sink_writer_identity = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
  }

  plan_options {
    target = [google_access_context_manager_service_perimeter.craftedsignal]
  }

  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset([var.state_audit_organization_sink_writer_identity]) &&
      toset(policy.ingress_to[0].resources) == toset(["projects/671785339580"]) &&
      toset([for operation in policy.ingress_to[0].operations : operation.service_name]) == toset(["logging.googleapis.com"]) &&
      toset(flatten([
        for operation in policy.ingress_to[0].operations : [for selector in operation.method_selectors : selector.method]
      ])) == toset(["LoggingServiceV2.WriteLogEntries"])
      if policy.title == "state-audit-org-sink-writer"
    ])
    error_message = "The organization sink writer must only write routed audit logs into the shared project."
  }
}

run "enforcement_refuses_documentation_only_operator_network" {
  command = plan
  variables {
    operator_access_cidrs = ["192.0.2.1/32"]
  }
  plan_options {
    target = [google_access_context_manager_service_perimeter.craftedsignal]
  }
  expect_failures = [google_access_context_manager_service_perimeter.craftedsignal]
}

run "runtime_report_archive_is_private_and_create_only" {
  command = plan

  assert {
    condition = (
      google_storage_bucket.runtime_security_reports.name == "craftedsignal-runtime-security-reports-671785339580" &&
      google_storage_bucket.runtime_security_reports.uniform_bucket_level_access &&
      google_storage_bucket.runtime_security_reports.public_access_prevention == "enforced" &&
      google_storage_bucket_iam_member.runtime_security_reports_writer.role == "roles/storage.objectCreator" &&
      google_storage_bucket_iam_member.runtime_security_reports_writer.member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com" &&
      toset(local.vpcsc_ingress_rules["runtime-security-report-archive"].operations["storage.googleapis.com"]) == toset(["google.storage.objects.create", "google.storage.buckets.testIamPermissions"])
    )
    error_message = "Runtime findings must go to private storage with create-only scanner access."
  }
}

run "repository_cutover_keeps_only_exact_wif_subjects" {
  command = plan
  variables { infrastructure_rebuild_cutover_enabled = true }
  plan_options { target = [google_access_context_manager_service_perimeter.craftedsignal] }

  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset([
        "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/subject/repo:CraftedSignal/infrastructure:ref:refs/heads/main",
        "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/subject/repo:CraftedSignal@217312886/infrastructure@1155322151:ref:refs/heads/main",
        "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/subject/repo:CraftedSignal@217312886/infrastructure@1477651392:ref:refs/heads/main",
      ])
      if policy.title == "github-wif-infrastructure"
    ])
    error_message = "Deployment ingress must use only the old legacy and two exact immutable subjects, including rollback."
  }

  assert {
    condition = one([
      for policy in google_access_context_manager_service_perimeter.craftedsignal.status[0].ingress_policies :
      toset(policy.ingress_from[0].identities) == toset([
        "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/subject/repo:CraftedSignal/infrastructure:ref:refs/heads/main",
        "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/subject/repo:CraftedSignal@217312886/infrastructure@1155322151:ref:refs/heads/main",
        "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/subject/repo:CraftedSignal@217312886/infrastructure@1477651392:ref:refs/heads/main",
      ])
      if policy.title == "github-wif-runtime-security"
    ])
    error_message = "Scanner ingress must use only the old legacy and two exact immutable subjects, including rollback."
  }
}

run "static_site_runtime_has_no_storage_ingress" {
  command = plan
  plan_options { target = [google_access_context_manager_service_perimeter.craftedsignal] }
  assert {
    condition     = !contains(keys(local.vpcsc_ingress_rules), "threat-feed-site-runtime")
    error_message = "The static image serves bundled files and must not retain an unused GCS ingress path."
  }
}

run "unprepared_feed_reader_identity_is_absent_from_both_boundaries" {
  command = plan
  plan_options { target = [google_access_context_manager_service_perimeter.craftedsignal] }
  variables { state_audit_organization_sink_writer_identity = "serviceAccount:organization-sink@reserved.example" }
  assert {
    condition = alltrue([for configuration in [
      google_access_context_manager_service_perimeter.craftedsignal.status[0],
      google_access_context_manager_service_perimeter.craftedsignal.spec[0],
      ] : length(configuration.ingress_policies) == 36 && alltrue([
        for policy in configuration.ingress_policies : policy.title != "feed-reader-runtime"
    ])])
    error_message = "An inactive reader identity must not block either perimeter configuration with a nonexistent service account."
  }
}

run "feed_reader_ingress_is_exact_identity_production_get_only" {
  variables {
    feed_reader_runtime_identity_ready            = true
    state_audit_organization_sink_writer_identity = "serviceAccount:organization-sink@reserved.example"
  }

  command = plan
  plan_options { target = [google_access_context_manager_service_perimeter.craftedsignal] }
  assert {
    condition = try(
      toset(local.vpcsc_ingress_rules["feed-reader-runtime"].identities) == toset(["serviceAccount:feed-reader-prod@craftedsignal-prod.iam.gserviceaccount.com"]) &&
      toset(local.vpcsc_ingress_rules["feed-reader-runtime"].resources) == toset(["projects/589210153874"]) &&
      local.vpcsc_ingress_rules["feed-reader-runtime"].source == "*" &&
      toset(keys(local.vpcsc_ingress_rules["feed-reader-runtime"].operations)) == toset(["storage.googleapis.com"]) &&
    toset(local.vpcsc_ingress_rules["feed-reader-runtime"].operations["storage.googleapis.com"]) == toset(["google.storage.objects.get"]), false)
    error_message = "The dedicated reader can only GET storage objects in production; IAM further restricts exact heads and immutable prefixes."
  }
  assert {
    condition = alltrue([for configuration in [
      google_access_context_manager_service_perimeter.craftedsignal.status[0],
      google_access_context_manager_service_perimeter.craftedsignal.spec[0],
      ] : length(configuration.ingress_policies) == 37 && length([
        for policy in configuration.ingress_policies : policy if policy.title == "feed-reader-runtime"
        ]) == 1 && alltrue([
        for policy in configuration.ingress_policies :
        toset(policy.ingress_from[0].identities) == toset(["serviceAccount:feed-reader-prod@craftedsignal-prod.iam.gserviceaccount.com"]) &&
        (policy.ingress_from[0].identity_type == null || policy.ingress_from[0].identity_type == "") &&
        length(policy.ingress_from[0].sources) == 1 && policy.ingress_from[0].sources[0].access_level == "*" &&
        toset(policy.ingress_to[0].resources) == toset(["projects/589210153874"]) &&
        length(coalesce(policy.ingress_to[0].roles, [])) == 0 && length(policy.ingress_to[0].operations) == 1 &&
        policy.ingress_to[0].operations[0].service_name == "storage.googleapis.com" &&
        length(policy.ingress_to[0].operations[0].method_selectors) == 1 &&
        policy.ingress_to[0].operations[0].method_selectors[0].method == "google.storage.objects.get"
        if policy.title == "feed-reader-runtime"
    ])])
    error_message = "A verified reader identity adds exactly one unchanged get-only rule to both existing36-rule boundaries."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
