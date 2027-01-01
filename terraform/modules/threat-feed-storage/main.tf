terraform {
  required_providers {
    google = { source = "hashicorp/google", version = ">= 7.31.0, < 9.0.0" }
  }
}

variable "project_id" { type = string }
variable "region" { type = string }
variable "publisher_service_account_email" { type = string }
variable "github_repository_id" {
  type    = string
  default = ""
  validation {
    condition     = var.github_repository_id == "" || can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "Supply the immutable numeric GitHub repository ID, or leave trust disabled."
  }
}

locals {
  release_workflow = "CraftedSignal/threat-feed/.github/workflows/release.yml@refs/heads/main"
  site_workflow    = "CraftedSignal/threat-feed/.github/workflows/site.yml@refs/heads/main"
  # The repository was named threat-feed-live when Terraform first bound it.
  legacy_release_workflow = "CraftedSignal/threat-feed-live/.github/workflows/release.yml@refs/heads/main"
  legacy_site_workflow    = "CraftedSignal/threat-feed-live/.github/workflows/site.yml@refs/heads/main"
  object_condition        = "resource.name.startsWith('projects/_/buckets/${google_storage_bucket.bundles.name}/objects/objects/sha256/')"
  site_condition          = "resource.name.startsWith('projects/_/buckets/${google_storage_bucket.bundles.name}/objects/site-snapshots/')"
}

# Private immutable objects include encrypted bundle segments, already-public
# plaintext STIX and site snapshots. Git records SHA-256 references; release CI
# packages the referenced feed bytes for public consumers. No keys belong here.
resource "google_storage_bucket" "bundles" {
  project                     = var.project_id
  name                        = "${var.project_id}-threat-feed-bundles"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  versioning { enabled = true }
  # A pruned object stays restorable for this long. Seven days is the
  # provider's default; it is pinned because pruning relies on it.
  soft_delete_policy { retention_duration_seconds = 604800 }
  # Every site publication stores a full copy of the website. Only these copies
  # may expire: a feed object of any age can still be referenced.
  lifecycle_rule {
    action { type = "Delete" }
    condition {
      age            = 7
      matches_prefix = ["site-snapshots/"]
    }
  }
  labels = { environment = "prod", purpose = "threat-feed-encrypted-bundles" }
  lifecycle { prevent_destroy = true }
}

# The creator role cannot overwrite or delete an object; deletion is granted
# separately below, for pruning only. Generation-match=0 in the publisher
# additionally prevents accidental replacement on upload.
resource "google_storage_bucket_iam_member" "publisher" {
  for_each = toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])
  bucket   = google_storage_bucket.bundles.name
  role     = each.value
  member   = "serviceAccount:${var.publisher_service_account_email}"
  condition {
    title      = "Immutable encrypted feed objects only"
    expression = local.object_condition
  }
}

# The publisher removes feed objects that the published tree stopped
# referencing; nothing else frees the bucket. Each role carries one permission.
# Cloud Storage checks listing on the bucket, so it cannot be limited to a
# prefix: the publisher can read every object name in this bucket, and still
# only the content below the feed-object prefix. Deletion is limited to that
# prefix. With it the publisher could also replace a feed object, which every
# reader detects: an object is named after its SHA-256 and verified on read.
resource "google_project_iam_custom_role" "object_lister" {
  project     = var.project_id
  role_id     = "threatFeedObjectLister"
  title       = "Threat feed object lister"
  description = "List object names in the threat feed bucket."
  permissions = ["storage.objects.list"]
}

resource "google_project_iam_custom_role" "object_pruner" {
  project     = var.project_id
  role_id     = "threatFeedObjectPruner"
  title       = "Threat feed object pruner"
  description = "Delete threat feed objects that the published tree no longer references."
  permissions = ["storage.objects.delete"]
}

resource "google_storage_bucket_iam_member" "publisher_list" {
  bucket = google_storage_bucket.bundles.name
  role   = "projects/${var.project_id}/roles/${google_project_iam_custom_role.object_lister.role_id}"
  member = "serviceAccount:${var.publisher_service_account_email}"
}

resource "google_storage_bucket_iam_member" "publisher_prune" {
  bucket = google_storage_bucket.bundles.name
  role   = "projects/${var.project_id}/roles/${google_project_iam_custom_role.object_pruner.role_id}"
  member = "serviceAccount:${var.publisher_service_account_email}"
  condition {
    title      = "Feed objects only"
    expression = local.object_condition
  }
}

resource "google_service_account" "reader" {
  project      = var.project_id
  account_id   = "threat-feed-bundle-reader"
  display_name = "Threat feed encrypted bundle release reader"
}

resource "google_storage_bucket_iam_member" "reader" {
  bucket = google_storage_bucket.bundles.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.reader.email}"
  condition {
    title      = "Immutable encrypted feed objects only"
    expression = local.object_condition
  }
}

resource "google_service_account" "site_publisher" {
  project      = var.project_id
  account_id   = "threat-feed-site-publisher"
  display_name = "Threat feed immutable site snapshot publisher"
}

resource "google_storage_bucket_iam_member" "site_publisher" {
  for_each = toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])
  bucket   = google_storage_bucket.bundles.name
  role     = each.value
  member   = "serviceAccount:${google_service_account.site_publisher.email}"
  condition {
    title      = "Immutable site snapshots only"
    expression = each.value == "roles/storage.objectViewer" ? "${local.site_condition} || ${local.object_condition}" : local.site_condition
  }
}

resource "google_service_account" "site_runtime" {
  project      = var.project_id
  account_id   = "threat-feed-site"
  display_name = "Threat feed static site runtime"
}

resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "threat-feed-build"
  display_name              = "Threat feed release reader"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  count                              = var.github_repository_id != "" ? 1 : 0
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-main"
  attribute_mapping = {
    "google.subject"                = "assertion.sub"
    "attribute.workflow_ref"        = "assertion.workflow_ref"
    "attribute.repository_id"       = "assertion.repository_id"
    "attribute.repository_owner_id" = "assertion.repository_owner_id"
  }
  attribute_condition = join(" && ", [
    "assertion.repository == 'CraftedSignal/threat-feed'",
    "assertion.repository_id == '${var.github_repository_id}'",
    "assertion.repository_owner_id == '217312886'",
    "assertion.repository_visibility == 'public'",
    "assertion.ref == 'refs/heads/main'",
    "((assertion.workflow_ref == '${local.release_workflow}' && assertion.event_name in ['push', 'workflow_dispatch']) || (assertion.workflow_ref == '${local.site_workflow}' && assertion.event_name in ['push', 'workflow_dispatch', 'schedule']))",
  ])
  oidc {
    issuer_uri        = "https://token.actions.githubusercontent.com"
    allowed_audiences = ["${google_iam_workload_identity_pool.github.name}/providers/github-main"]
  }
}

resource "google_service_account_iam_member" "release_threat_feed" {
  count              = var.github_repository_id != "" ? 1 : 0
  service_account_id = google_service_account.reader.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${local.release_workflow}"
  depends_on         = [google_iam_workload_identity_pool_provider.github]
}

resource "google_service_account_iam_member" "site_publish_threat_feed" {
  count              = var.github_repository_id != "" ? 1 : 0
  service_account_id = google_service_account.site_publisher.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${local.site_workflow}"
  depends_on         = [google_iam_workload_identity_pool_provider.github]
}

# Bindings from before the repository was renamed to threat-feed. An IAM member
# cannot change in place, so renaming these would be a replacement, and the
# production plan safety check rejects every delete or replacement. They grant
# nothing: the provider condition above admits only CraftedSignal/threat-feed,
# so no token can carry a threat-feed-live workflow_ref. Removing them is an
# intentional destruction and needs its own reviewed safety-policy change.
resource "google_service_account_iam_member" "release" {
  count              = var.github_repository_id != "" ? 1 : 0
  service_account_id = google_service_account.reader.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${local.legacy_release_workflow}"
  depends_on         = [google_iam_workload_identity_pool_provider.github]
}

resource "google_service_account_iam_member" "site_publish" {
  count              = var.github_repository_id != "" ? 1 : 0
  service_account_id = google_service_account.site_publisher.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${local.legacy_site_workflow}"
  depends_on         = [google_iam_workload_identity_pool_provider.github]
}

output "bucket_name" { value = google_storage_bucket.bundles.name }
output "reader_service_account_email" { value = google_service_account.reader.email }
output "site_publisher_service_account_email" { value = google_service_account.site_publisher.email }
output "site_runtime_service_account_email" { value = google_service_account.site_runtime.email }
output "workload_identity_provider" { value = try(google_iam_workload_identity_pool_provider.github[0].name, "") }
