# Bootstrap and rotation tooling owns the production secret versions. Preserve
# existing versions while removing Terraform's state ownership of their payloads.
removed {
  from = google_secret_manager_secret_version.prod_slack_webhook

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_secret_manager_secret_version.prod_license_key

  lifecycle {
    destroy = false
  }
}