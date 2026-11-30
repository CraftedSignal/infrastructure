mock_provider "kubernetes" {
  override_during = plan
}

variables {
  scanner_service_account_email = "sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
}

run "inventory_can_only_list_pods_and_nodes" {
  command = plan

  assert {
    condition = (
      kubernetes_cluster_role_v1.inventory.metadata[0].name == "runtime-security-inventory" &&
      length(kubernetes_cluster_role_v1.inventory.rule) == 1 &&
      toset(kubernetes_cluster_role_v1.inventory.rule[0].api_groups) == toset([""]) &&
      toset(kubernetes_cluster_role_v1.inventory.rule[0].resources) == toset(["pods", "nodes"]) &&
      toset(kubernetes_cluster_role_v1.inventory.rule[0].verbs) == toset(["list"])
    )
    error_message = "The scanner needs cluster-wide list inventory, without secret reads, workload writes or exec."
  }

  assert {
    condition = (
      length(kubernetes_cluster_role_binding_v1.inventory.subject) == 1 &&
      kubernetes_cluster_role_binding_v1.inventory.subject[0].kind == "User" &&
      kubernetes_cluster_role_binding_v1.inventory.subject[0].name == "sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com" &&
      kubernetes_cluster_role_binding_v1.inventory.role_ref[0].name == "runtime-security-inventory" &&
      kubernetes_cluster_role_binding_v1.inventory.role_ref[0].kind == "ClusterRole"
    )
    error_message = "Only the dedicated Google service account may use the inventory role."
  }
}

run "deployment_identity_cannot_be_selected" {
  command = plan

  variables {
    scanner_service_account_email = "sa-app-deploy-prod@craftedsignal-prod.iam.gserviceaccount.com"
  }

  expect_failures = [var.scanner_service_account_email]
}
