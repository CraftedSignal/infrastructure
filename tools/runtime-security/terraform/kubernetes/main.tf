resource "kubernetes_cluster_role_v1" "inventory" {
  metadata {
    name = "runtime-security-inventory"
  }

  rule {
    api_groups = [""]
    resources  = ["pods", "nodes"]
    verbs      = ["list"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "inventory" {
  metadata {
    name = "runtime-security-inventory"
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.inventory.metadata[0].name
  }

  subject {
    api_group = "rbac.authorization.k8s.io"
    kind      = "User"
    name      = var.scanner_service_account_email
  }
}
