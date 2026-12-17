output "bundle_bucket_name" {
  description = "Bucket that holds the immutable threat-feed objects."
  value       = google_storage_bucket.bundles.name
}
