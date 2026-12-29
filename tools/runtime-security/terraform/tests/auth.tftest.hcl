mock_provider "google" {
  override_during = plan

  mock_resource "google_service_account" {
    defaults = {
      email = "sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared/serviceAccounts/sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_iam_workload_identity_pool" {
    defaults = {
      name = "projects/671785339580/locations/global/workloadIdentityPools/runtime-security"
    }
  }
}

variables {
  prod_project_number = "589210153874"
}

run "dedicated_workflow_identity_and_read_only_inventory" {
  command = plan

  assert {
    condition = (
      google_service_account.scanner.project == "craftedsignal-shared" &&
      google_service_account.scanner.account_id == "sa-runtime-security" &&
      google_iam_workload_identity_pool.scanner.workload_identity_pool_id == "runtime-security"
    )
    error_message = "The scanner must have its own service account and federation pool."
  }

  assert {
    condition = google_iam_workload_identity_pool_provider.scanner.attribute_condition == join(" && ", [
      "(assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1155322151')",
      "assertion.repository_owner_id == '217312886'",
      "assertion.repository_visibility == 'private'",
      "assertion.ref == 'refs/heads/main'",
      "assertion.workflow_ref == 'CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main'",
      "assertion.event_name in ['schedule', 'workflow_dispatch']",
    ])
    error_message = "Only the immutable repository/owner identities and reviewed main workflow events may federate."
  }

  assert {
    condition = (
      google_service_account_iam_member.federation.role == "roles/iam.workloadIdentityUser" &&
      google_service_account_iam_member.federation.member == "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/attribute.repository_id/1155322151" &&
      length(google_service_account_iam_member.federation_rebuild) == 0 &&
      google_iam_workload_identity_pool_provider.scanner.oidc[0].issuer_uri == "https://token.actions.githubusercontent.com" &&
      toset(google_iam_workload_identity_pool_provider.scanner.oidc[0].allowed_audiences) == toset(["projects/671785339580/locations/global/workloadIdentityPools/runtime-security/providers/github-main"])
    )
    error_message = "Federation must bind only this repository in the dedicated pool, with the expected audience."
  }

  assert {
    condition = alltrue([
      for project in ["craftedsignal-prod", "craftedsignal-shared"] :
      toset(google_project_iam_custom_role.inventory[project].permissions) == toset([
        "run.services.list", "run.services.get", "run.revisions.get", "run.jobs.list",
        "run.executions.list", "run.tasks.list", "serviceusage.services.get",
      ]) && google_project_iam_member.inventory[project].member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
    ])
    error_message = "Inventory must have exactly the required Run/Service Usage reads in each scoped project."
  }

  assert {
    condition = (
      toset(google_project_iam_custom_role.cluster.permissions) == toset(["container.clusters.get", "container.clusters.connect"]) &&
      google_project_iam_member.cluster.project == "craftedsignal-prod" &&
      google_project_iam_member.cluster.condition[0].expression == "resource.type == 'container.googleapis.com/Cluster' && resource.name in ['projects/craftedsignal-prod/locations/europe-west1/clusters/craftedsignal-prod', 'projects/589210153874/locations/europe-west1/clusters/craftedsignal-prod']"
    )
    error_message = "GKE access must be metadata/connect only, scoped to this production cluster."
  }

  assert {
    condition = (
      toset(keys(google_artifact_registry_repository_iam_member.images)) == toset(["craftedsignal", "error-reporting"]) &&
      alltrue([for binding in google_artifact_registry_repository_iam_member.images :
        binding.role == "roles/artifactregistry.reader" && binding.project == "craftedsignal-shared" &&
        binding.location == "europe-west1" && binding.member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
      ])
    )
    error_message = "Image permissions must be repository readers, without project-wide artifact access."
  }
}

run "scanner_cutover_keeps_workflow_and_identity_pinned" {
  command = plan
  variables { infrastructure_rebuild_cutover_enabled = true }

  assert {
    condition = google_iam_workload_identity_pool_provider.scanner.attribute_condition == join(" && ", [
      "((assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1155322151') || (assertion.repository == 'CraftedSignal/infrastructure' && assertion.repository_id == '1477651392'))",
      "assertion.repository_owner_id == '217312886'",
      "assertion.repository_visibility == 'private'",
      "assertion.ref == 'refs/heads/main'",
      "assertion.workflow_ref == 'CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main'",
      "assertion.event_name in ['schedule', 'workflow_dispatch']",
    ])
    error_message = "Both exact infrastructure identities must still require the private canonical main scanner workflow and permitted events."
  }

  assert {
    condition = (
      length(google_service_account_iam_member.federation_rebuild) == 1 &&
      google_service_account_iam_member.federation_rebuild[0].role == "roles/iam.workloadIdentityUser" &&
      google_service_account_iam_member.federation_rebuild[0].member == "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/attribute.repository_id/1477651392"
    )
    error_message = "The rebuilt repo needs only its exact-ID scanner binding during cutover."
  }
}

run "invalid_project_number_is_rejected" {
  command = plan

  variables {
    prod_project_number = "not-a-project-number"
  }

  expect_failures = [var.prod_project_number]
}

run "public_scanner_is_absent_by_default" {
  command = plan
  assert {
    condition     = length(google_iam_workload_identity_pool.scanner_public) == 0 && length(google_iam_workload_identity_pool_provider.scanner_public) == 0 && length(google_service_account_iam_member.scanner_public) == 0
    error_message = "The default private scanner has no public identity or grant."
  }
}
run "prepared_public_scanner_stays_disabled_and_scoped" {
  command = plan
  variables { public_identity_prepared = true }
  assert {
    condition     = length(google_iam_workload_identity_pool_provider.scanner_public[0].display_name) > 0 && length(google_iam_workload_identity_pool_provider.scanner_public[0].display_name) <= 32
    error_message = "The public scanner provider display name must fit Google's 32-character limit."
  }
  assert {
    condition     = google_iam_workload_identity_pool.scanner_public[0].disabled && google_iam_workload_identity_pool_provider.scanner_public[0].disabled && length(google_service_account_iam_member.scanner_public) == 1
    error_message = "Scanner preparation must not activate its public identity."
  }
  assert {
    condition     = alltrue([for value in ["assertion.repository_visibility == 'public'", "assertion.repository_id == '1477651392'", "assertion.repository_owner_id == '217312886'", "assertion.ref == 'refs/heads/main'", "runtime-security.yml@refs/heads/main", "assertion.event_name in ['schedule', 'workflow_dispatch']"] : strcontains(google_iam_workload_identity_pool_provider.scanner_public[0].attribute_condition, value)])
    error_message = "Public scanner must be restricted to the canonical main workflow and permitted events."
  }
}
run "scanner_cannot_enable_without_preparing" {
  command = plan
  variables { public_identity_enabled = true }
  expect_failures = [var.public_identity_enabled]
}

run "explicit_public_scanner_enable_keeps_exact_trust" {
  command = plan
  variables {
    public_identity_prepared = true
    public_identity_enabled  = true
  }
  assert {
    condition     = !google_iam_workload_identity_pool.scanner_public[0].disabled && !google_iam_workload_identity_pool_provider.scanner_public[0].disabled && strcontains(google_iam_workload_identity_pool_provider.scanner_public[0].attribute_condition, "assertion.repository_visibility == 'public'") && strcontains(google_iam_workload_identity_pool_provider.scanner_public[0].attribute_condition, "assertion.event_name != 'pull_request'")
    error_message = "Enabling the separate scanner provider must retain public-only and PR-deny trust."
  }
}
