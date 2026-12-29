# These legacy collections also held production IAM. The shared root moves
# its own instances to shared_project_iam before this removes the remaining
# production tracking. Existing cloud roles and bindings are never destroyed.
removed {
  from = google_project_iam_custom_role.inventory
  lifecycle { destroy = false }
}
removed {
  from = google_project_iam_member.inventory
  lifecycle { destroy = false }
}
removed {
  from = google_project_iam_custom_role.cluster
  lifecycle { destroy = false }
}
removed {
  from = google_project_iam_member.cluster
  lifecycle { destroy = false }
}
