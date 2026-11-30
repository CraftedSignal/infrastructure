output "cluster_role_name" {
  description = "Cluster role restricted to listing pods and nodes."
  value       = kubernetes_cluster_role_v1.inventory.metadata[0].name
}
