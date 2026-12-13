mock_provider "google" {
  override_during = plan

  override_resource {
    target = google_project.prod
    values = {
      number = "589210153874"
    }
  }

  override_resource {
    target = google_artifact_registry_repository.containers
    values = {
      name = "craftedsignal"
    }
  }

  override_resource {
    target = google_artifact_registry_repository.error_reporting
    values = {
      name = "error-reporting"
    }
  }

  override_resource {
    target = google_artifact_registry_repository.downloads[0]
    values = {
      name = "downloads"
    }
  }

  override_resource {
    target = google_service_account.downloads_release[0]
    values = {
      email = "sa-downloads-release@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-downloads-release@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_iam_workload_identity_pool.github
    values = {
      name = "projects/671785339580/locations/global/workloadIdentityPools/github-actions"
    }
  }

  override_resource {
    target = google_service_account.platform_release
    values = {
      email = "sa-platform-release@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-platform-release@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_service_account.app_image_deploy
    values = {
      email = "sa-app-image-deploy@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-app-image-deploy@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }
}
variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"

  operator_access_cidrs      = ["198.51.100.10/32"]
  project_id                 = "craftedsignal-shared"
  org_id                     = "123456789"
  billing_account            = "ABCDEF-123456-ABCDEF"
  prod_project_id            = "craftedsignal-prod"
  enable_billing_export_view = false
}

run "container_cleanup_is_enforced_after_dry_run" {
  command = plan

  plan_options {
    target = [google_artifact_registry_repository.containers]
  }

  assert {
    condition     = !google_artifact_registry_repository.containers.cleanup_policy_dry_run
    error_message = "The main image repository must enforce its reviewed cleanup policy after the dry-run observation period."
  }
}

run "managed_scanning_is_replaced_only_for_main_container_repository" {
  command = plan

  plan_options {
    target = [
      google_artifact_registry_repository.containers,
      google_artifact_registry_repository.error_reporting,
      google_project_service.container_scanning,
      google_project_service.prod,
    ]
  }

  assert {
    condition     = try(google_artifact_registry_repository.containers.vulnerability_scanning_config[0].enablement_config == "DISABLED", false)
    error_message = "The high-volume application repository must disable managed scanning after the fail-closed CI scanner is in place."
  }

  assert {
    condition     = length(google_artifact_registry_repository.error_reporting.vulnerability_scanning_config) == 0
    error_message = "Managed scanning must remain at its provider default for the error-reporting repository."
  }

  assert {
    condition     = google_project_service.container_scanning.service == "containerscanning.googleapis.com"
    error_message = "The Container Scanning API must remain enabled for repositories that retain managed scanning."
  }

  assert {
    condition     = google_project_service.prod["containeranalysis.googleapis.com"].service == "containeranalysis.googleapis.com"
    error_message = "Container Analysis must remain enabled for Binary Authorization and attestations."
  }
}

run "prod_cloud_run_deployer_can_read_cross_project_images" {
  command = plan

  assert {
    condition = length([
      for binding in google_artifact_registry_repository_iam_member.readers : binding
      if binding.repository == google_artifact_registry_repository.containers.name &&
      binding.member == "serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com" &&
      binding.role == "roles/artifactregistry.reader"
    ]) == 1
    error_message = "The prod Terraform deployer must have repository-scoped read access to the feed-notifier image."
  }

  assert {
    condition = length([
      for binding in google_artifact_registry_repository_iam_member.readers : binding
      if binding.repository == google_artifact_registry_repository.error_reporting.name &&
      binding.member == "serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com" &&
      binding.role == "roles/artifactregistry.reader"
    ]) == 1
    error_message = "The prod Terraform deployer must have repository-scoped read access to the error-reporting ingestor image."
  }

  assert {
    condition = alltrue([
      google_artifact_registry_repository_iam_member.error_reporting_prod_reader.repository == google_artifact_registry_repository.error_reporting.name,
      google_artifact_registry_repository_iam_member.error_reporting_prod_reader.role == "roles/artifactregistry.reader",
      endswith(google_artifact_registry_repository_iam_member.error_reporting_prod_reader.member, "@serverless-robot-prod.iam.gserviceaccount.com"),
    ])
    error_message = "The prod Cloud Run service agent must retain repository-scoped access to error-reporting images."
  }
}

run "platform_release_and_app_deploy_use_repo_scoped_keyless_identities" {
  command = plan

  assert {
    condition = alltrue([
      google_artifact_registry_repository_iam_member.platform_release_writer.repository == google_artifact_registry_repository.containers.name,
      google_artifact_registry_repository_iam_member.platform_release_writer.role == "roles/artifactregistry.writer",
      google_artifact_registry_repository_iam_member.platform_release_writer.member == "serviceAccount:sa-platform-release@craftedsignal-shared.iam.gserviceaccount.com",
      google_service_account_iam_member.platform_release_workload_identity.member == "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:CraftedSignal/platform:ref:refs/heads/main",
    ])
    error_message = "The platform release must push through a repository-scoped, main-only keyless identity."
  }

  assert {
    condition = alltrue([
      google_artifact_registry_repository_iam_member.app_image_deploy_reader.repository == google_artifact_registry_repository.containers.name,
      google_artifact_registry_repository_iam_member.app_image_deploy_reader.role == "roles/artifactregistry.reader",
      google_artifact_registry_repository_iam_member.app_image_deploy_reader.member == "serviceAccount:sa-app-image-deploy@craftedsignal-shared.iam.gserviceaccount.com",
      google_service_account_iam_member.app_image_deploy_workload_identity.member == "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-app.yml@refs/heads/main",
    ])
    error_message = "The deploy verifier must read images through a repository-scoped, main-only keyless identity."
  }

  assert {
    condition     = strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "assertion.repository == 'CraftedSignal/platform'")
    error_message = "The shared GitHub OIDC provider must admit the platform repository before its dedicated identity can be impersonated."
  }
}

run "github_oidc_accepts_only_allowed_repository_main_refs" {
  command = plan

  assert {
    condition = alltrue([
      strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "assertion.repository_owner_id == '217312886' && assertion.ref == 'refs/heads/main'"),
      strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "(assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1155322151' && assertion.repository_visibility == 'private')"),
      strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "(assertion.repository == 'CraftedSignal/error-reporting' && assertion.repository_id == '1314699464' && assertion.repository_owner_id == '217312886' && assertion.repository_visibility == 'public' && assertion.workflow_ref == 'CraftedSignal/error-reporting/.github/workflows/release.yml@refs/heads/main' && assertion.event_name == 'workflow_dispatch')"),
      strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "(assertion.repository == 'CraftedSignal/platform' && assertion.repository_id == '1125331223' && assertion.repository_visibility == 'private')"),
    ])
    error_message = "Federation requires the trusted main ref, immutable organization ID, paired repository name/ID, and the appropriate visibility and events."
  }

  assert {
    condition     = google_service_account_iam_member.error_reporting_workload_identity.member == "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:CraftedSignal@217312886/error-reporting@1314699464:ref:refs/heads/main"
    error_message = "Error reporting must use the live immutable owner/repository-ID main subject; the legacy name-only subject never matches this repository."
  }
}

# The downloads repository ID is supplied here because the committed default
# deliberately omits it until that repository exists (see variables.tf).
run "downloads_release_uses_a_repository_scoped_keyless_identity" {
  command = plan

  variables {
    enable_downloads               = true
    downloads_github_repository_id = "1000000001"
    github_repository_ids = {
      "CraftedSignal/infrastructure"  = "1155322151"
      "CraftedSignal/error-reporting" = "1314699464"
      "CraftedSignal/platform"        = "1125331223"
      "CraftedSignal/downloads"       = "1000000001"
    }
  }

  assert {
    condition = alltrue([
      google_artifact_registry_repository_iam_member.downloads_release_writer[0].repository == google_artifact_registry_repository.downloads[0].name,
      google_artifact_registry_repository_iam_member.downloads_release_writer[0].role == "roles/artifactregistry.writer",
      google_artifact_registry_repository_iam_member.downloads_release_writer[0].member == "serviceAccount:sa-downloads-release@craftedsignal-shared.iam.gserviceaccount.com",
      google_service_account_iam_member.downloads_release_workload_identity[0].member == "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/CraftedSignal/downloads/.github/workflows/release.yml@refs/heads/main",
    ])
    error_message = "The downloads release must push through a repository-scoped keyless identity bound to its own repository."
  }

  assert {
    condition     = strcontains(google_iam_workload_identity_pool_provider.github.attribute_condition, "(assertion.repository == 'CraftedSignal/downloads' && assertion.repository_id == '1000000001' && assertion.repository_visibility == 'private')")
    error_message = "The shared GitHub OIDC provider must pair the downloads repository name with its immutable ID."
  }

  assert {
    condition = alltrue([
      length([
        for binding in google_artifact_registry_repository_iam_member.readers : binding
        if binding.repository == google_artifact_registry_repository.downloads[0].name &&
        binding.member == "serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com" &&
        binding.role == "roles/artifactregistry.reader"
      ]) == 1,
      google_artifact_registry_repository_iam_member.downloads_prod_reader[0].repository == google_artifact_registry_repository.downloads[0].name,
      google_artifact_registry_repository_iam_member.downloads_prod_reader[0].role == "roles/artifactregistry.reader",
      endswith(google_artifact_registry_repository_iam_member.downloads_prod_reader[0].member, "@serverless-robot-prod.iam.gserviceaccount.com"),
    ])
    error_message = "The prod Terraform deployer and Cloud Run service agent must have repository-scoped read access to the download-gate image."
  }
}

run "reject_unpinned_repository_trust" {
  command = plan
  variables {
    github_repository_ids = {
      "CraftedSignal/infrastructure" = "1477651392"
    }
  }
  plan_options {
    target = [google_iam_workload_identity_pool_provider.github]
  }
  expect_failures = [google_iam_workload_identity_pool_provider.github]
}


run "signed_workflow_mapping_preserves_subject_and_separates_terraform" {
  command = plan

  assert {
    condition = alltrue([
      google_iam_workload_identity_pool_provider.github.attribute_mapping["google.subject"] == "assertion.sub",
      google_iam_workload_identity_pool_provider.github.attribute_mapping["attribute.workflow_ref"] == "assertion.workflow_ref",
      google_service_account_iam_member.terraform_workload_identity.member == "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-infra.yml@refs/heads/main",
    ])
    error_message = "Shared Terraform must accept only deploy-infra on main, using the signed workflow claim without changing VPC-SC subject identity."
  }
}

run "rebuilt_repository_cutover_preserves_exact_private_name_id_pairs" {
  command = plan
  variables { infrastructure_rebuild_cutover_enabled = true }
  plan_options { target = [google_iam_workload_identity_pool_provider.github] }
  assert {
    condition = google_iam_workload_identity_pool_provider.github.attribute_condition == join(" && ", [
      "assertion.repository_owner_id == '217312886'",
      "assertion.ref == 'refs/heads/main'",
      "((assertion.repository == 'CraftedSignal/error-reporting' && assertion.repository_id == '1314699464' && assertion.repository_owner_id == '217312886' && assertion.repository_visibility == 'public' && assertion.workflow_ref == 'CraftedSignal/error-reporting/.github/workflows/release.yml@refs/heads/main' && assertion.event_name == 'workflow_dispatch') || (assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1155322151' && assertion.repository_visibility == 'private') || (assertion.repository == 'CraftedSignal/platform' && assertion.repository_id == '1125331223' && assertion.repository_visibility == 'private') || (assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1477651392' && assertion.repository_visibility == 'private' && (assertion.event_name == 'push' || assertion.event_name == 'workflow_dispatch' || assertion.event_name == 'schedule')))",
      "(assertion.repository_id != '1477651392' || (attribute.run_id != 'missing' && attribute.run_id != '46638290725'))",
    ])
    error_message = "Cutover must preserve the exact private infrastructure identities, the canonical public release workflow, and the new infrastructure event restriction."
  }
}

run "reject_cutover_with_changed_organization" {
  command = plan
  variables {
    infrastructure_rebuild_cutover_enabled = true
    github_repository_owner_id             = "123456789"
  }
  plan_options { target = [google_iam_workload_identity_pool_provider.github] }
  expect_failures = [google_iam_workload_identity_pool_provider.github]
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
