# terraform/modules/downloads/public-access.tf
#
# The download gate is public: it signs license holders in itself. A Cloud Run
# service behind a public load balancer needs an `allUsers` invoker binding,
# and the project's `iam.allowedPolicyMemberDomains` policy blocks that
# binding on any resource not tagged `<project>/public_access=true`
# (see modules/feed-notifier/public-access.tf, which owns the tag key, the tag
# value and the tag-conditioned policy rule; each exists once per project).
#
# Created when var.public_invocation is true. Bind the existing tag value to
# this service by passing its ID; the binding has to exist before the invoker
# binding is accepted.

locals {
  enable_public_access = local.deploy_service && var.public_invocation
}

# A Cloud Run service is a regional resource, so its tag binding goes through
# the location-aware resource and names the project by number.
resource "google_tags_location_tag_binding" "downloads_public" {
  count     = local.enable_public_access && var.public_access_tag_value != "" ? 1 : 0
  parent    = "//run.googleapis.com/projects/${var.project_number}/locations/${var.region}/services/${google_cloud_run_v2_service.downloads[0].name}"
  tag_value = var.public_access_tag_value
  location  = var.region
}

resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = local.enable_public_access ? 1 : 0
  project  = google_cloud_run_v2_service.downloads[0].project
  location = google_cloud_run_v2_service.downloads[0].location
  name     = google_cloud_run_v2_service.downloads[0].name
  role     = "roles/run.invoker"
  member   = "allUsers"

  depends_on = [google_tags_location_tag_binding.downloads_public]
}
