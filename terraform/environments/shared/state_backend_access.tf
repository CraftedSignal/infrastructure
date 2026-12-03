# Preserve existing addresses during the staged migration before count is used
# to remove production-only grants from the legacy shared bucket.
locals {
  legacy_state_access_bindings = var.shared_state_backend_migrated ? {} : {
    "roles/storage.legacyBucketOwner"  = ["projectOwner:${var.project_id}"]
    "roles/storage.legacyBucketReader" = []
    "roles/storage.legacyObjectOwner"  = ["projectOwner:${var.project_id}"]
    "roles/storage.legacyObjectReader" = []
  }
}

moved {
  from = google_project_iam_custom_role.prod_state_objects
  to   = google_project_iam_custom_role.prod_state_objects[0]
}

moved {
  from = google_project_iam_custom_role.state_listing
  to   = google_project_iam_custom_role.state_listing[0]
}

moved {
  from = google_storage_bucket_iam_member.prod_terraform_state
  to   = google_storage_bucket_iam_member.prod_terraform_state[0]
}

moved {
  from = google_storage_bucket_iam_member.prod_terraform_state_listing
  to   = google_storage_bucket_iam_member.prod_terraform_state_listing[0]
}

# Keep the legacy recovery policy managed during audit preparation. After the
# shared state copy, the migration workflow detaches these addresses from state
# without changing the existing bucket policy.
resource "google_storage_bucket_iam_binding" "state_legacy_access" {
  for_each = local.legacy_state_access_bindings

  bucket  = "craftedsignal-tfstate"
  role    = each.key
  members = each.value
}

resource "google_project_iam_custom_role" "prod_state_objects" {
  count       = var.state_backends_migrated ? 0 : 1
  project     = var.project_id
  role_id     = "terraformProdStateObjects"
  title       = "Production Terraform state objects"
  description = "Backend payload and lock operations; grant only with a production-prefix condition."
  permissions = [
    "storage.objects.get",
    "storage.objects.create",
    "storage.objects.update",
    "storage.objects.delete",
  ]
}

resource "google_project_iam_custom_role" "state_listing" {
  count       = var.state_backends_migrated ? 0 : 1
  project     = var.project_id
  role_id     = "terraformStateList"
  title       = "Terraform backend object listing"
  description = "List backend object names without granting payload access or mutation."
  permissions = ["storage.objects.list"]
}

resource "google_storage_bucket_iam_member" "prod_terraform_state_listing" {
  count  = var.state_backends_migrated ? 0 : 1
  bucket = "craftedsignal-tfstate"
  role   = google_project_iam_custom_role.state_listing[0].id
  member = "serviceAccount:sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"
}

resource "google_storage_bucket_iam_member" "shared_state_bucket_admin" {
  count  = var.state_bucket_audit_prepared ? 1 : 0
  bucket = "craftedsignal-tfstate-shared-671785339580"
  role   = "roles/storage.admin"
  member = "serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"
}
