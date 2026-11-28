resource "google_storage_bucket_iam_member" "terraform_state_bucket_admin" {
  bucket = "craftedsignal-tfstate-prod-589210153874"
  role   = "roles/storage.admin"
  member = "serviceAccount:${module.security.terraform_service_account_email}"
}