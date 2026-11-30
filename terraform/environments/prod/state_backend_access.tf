# Bootstrap this bucket-scoped grant before migration. After migration,
# Terraform adopts and maintains the production identity's own backend access.
resource "google_storage_bucket_iam_member" "terraform_state_bucket_admin" {
  bucket = "craftedsignal-tfstate-prod-589210153874"
  role   = "roles/storage.admin"
  member = "serviceAccount:sa-terraform-prod@${var.project_id}.iam.gserviceaccount.com"

  lifecycle {
    prevent_destroy = true
  }
}
