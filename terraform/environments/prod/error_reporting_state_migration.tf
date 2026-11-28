# The error-reporting bootstrap process owns secret versions. Remove the
# Terraform-managed copies from state without destroying the existing versions.
removed {
  from = module.error_reporting.google_secret_manager_secret_version.private_keys

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.error_reporting.google_secret_manager_secret_version.slack_webhook

  lifecycle {
    destroy = false
  }
}