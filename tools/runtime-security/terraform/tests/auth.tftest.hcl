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
      "assertion.repository_id == '1477651392'",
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
      google_service_account_iam_member.federation.member == "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/attribute.repository_id/1477651392" &&
      google_iam_workload_identity_pool_provider.scanner.oidc[0].issuer_uri == "https://token.actions.githubusercontent.com" &&
      toset(google_iam_workload_identity_pool_provider.scanner.oidc[0].allowed_audiences) == toset(["projects/671785339580/locations/global/workloadIdentityPools/runtime-security/providers/github-main"])
    )
    error_message = "Federation must bind only this repository in the dedicated pool, with the expected audience."
  }

  assert {
    condition = alltrue([
      for project in ["craftedsignal-prod", "craftedsignal-shared"] :
      toset(google_project_iam_custom_role.inventory[project].permissions) == toset([
        "run.services.list", "run.revisions.get", "run.jobs.list",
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

run "invalid_project_number_is_rejected" {
  command = plan

  variables {
    prod_project_number = "not-a-project-number"
  }

  expect_failures = [var.prod_project_number]
}
