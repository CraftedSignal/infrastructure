mock_provider "google" { override_during = plan }
variables {
  project_id                    = "craftedsignal-shared"
  scanner_service_account_email = "sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
}
run "shared_inventory_has_exact_reads_and_no_cluster_access" {
  command = plan
  assert {
    condition = (
      output.inventory.project == "craftedsignal-shared" &&
      output.inventory.role_id == "runtimeArtifactInventory" &&
      toset(output.inventory.permissions) == toset(["run.services.list", "run.services.get", "run.revisions.get", "run.jobs.list", "run.executions.list", "run.tasks.list", "serviceusage.services.get"]) &&
      output.inventory.member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com" &&
      output.cluster == null
    )
    error_message = "One project owner grants only inventory reads to the dedicated scanner, without cluster access."
  }
}
run "production_owner_preserves_exact_cluster_condition_and_inventory_reads" {
  command = plan
  variables {
    project_id = "craftedsignal-prod"
    cluster    = { name = "craftedsignal-prod", location = "europe-west1", project_number = "589210153874" }
  }
  assert {
    condition = (
      output.inventory.project == "craftedsignal-prod" &&
      output.inventory.member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com" &&
      toset(output.inventory.permissions) == toset(["run.services.list", "run.services.get", "run.revisions.get", "run.jobs.list", "run.executions.list", "run.tasks.list", "serviceusage.services.get"]) &&
      output.cluster.project == "craftedsignal-prod" &&
      output.cluster.role_id == "runtimeClusterConnect" &&
      toset(output.cluster.permissions) == toset(["container.clusters.get", "container.clusters.connect"]) &&
      output.cluster.member == "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com" &&
      output.cluster.condition == "resource.type == 'container.googleapis.com/Cluster' && resource.name in ['projects/craftedsignal-prod/locations/europe-west1/clusters/craftedsignal-prod', 'projects/589210153874/locations/europe-west1/clusters/craftedsignal-prod']"
    )
    error_message = "Production owns its scanner reads and exactly the original cluster condition; no shared identity administration is delegated."
  }
}
run "invalid_cluster_project_number_is_rejected" {
  command = plan
  variables { cluster = { name = "craftedsignal-prod", location = "europe-west1", project_number = "not-a-project-number" } }
  expect_failures = [var.cluster]
}
