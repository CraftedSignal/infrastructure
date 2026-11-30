# The proxy deployment predates Terraform ownership. Bring its existing
# NetworkPolicy under the same reviewed plan as the Temporal server policies.
resource "kubernetes_manifest" "temporal_cloudsql_proxy_network_policy" {
  manifest = yamldecode(file("${path.module}/../../../k8s/temporal/cloudsql-proxy-netpol.yaml"))

  # The imported policy was managed by kubectl-client-side-apply. Transfer its
  # reviewed ingress/egress fields to Terraform rather than retaining two owners.
  field_manager {
    name            = "Terraform"
    force_conflicts = true
  }

  depends_on = [kubernetes_namespace_v1.temporal]
}

import {
  to = kubernetes_manifest.temporal_cloudsql_proxy_network_policy
  id = "apiVersion=networking.k8s.io/v1,kind=NetworkPolicy,namespace=temporal-system,name=cloudsql-proxy-egress"
}
