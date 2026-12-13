# The inherited ingress restriction prevents the explicitly approved direct
# reporting service. Replace only this dedicated project's constraint; never
# alter organization/folder, production/shared or unrelated policy settings.
resource "google_org_policy_policy" "reporting_ingress" {
  count  = local.enabled ? 1 : 0
  name   = "projects/${google_project.reporting.number}/policies/run.allowedIngress"
  parent = "projects/${google_project.reporting.number}"

  spec {
    inherit_from_parent = false
    rules {
      values {
        allowed_values = ["all"]
      }
    }
  }

  depends_on = [google_project_service.reporting["orgpolicy.googleapis.com"]]
}
