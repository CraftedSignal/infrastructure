output "inventory" {
  description = "Inventory owner and exact scanner permission/binding contract."
  value = {
    project     = google_project_iam_custom_role.inventory.project
    role_id     = google_project_iam_custom_role.inventory.role_id
    permissions = google_project_iam_custom_role.inventory.permissions
    member      = google_project_iam_member.inventory.member
  }
}

output "cluster" {
  description = "Optional cluster owner and exact scanner permission/binding contract."
  value = var.cluster == null ? null : {
    project     = google_project_iam_custom_role.cluster[0].project
    role_id     = google_project_iam_custom_role.cluster[0].role_id
    permissions = google_project_iam_custom_role.cluster[0].permissions
    member      = google_project_iam_member.cluster[0].member
    condition   = google_project_iam_member.cluster[0].condition[0].expression
  }
}
