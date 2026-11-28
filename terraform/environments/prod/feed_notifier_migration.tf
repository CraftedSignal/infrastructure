# One-time state cleanup for feed-notifier SMTP secrets that are no longer
# managed by the module. Preserve the existing Secret Manager objects.

removed {
  from = module.feed_notifier.google_secret_manager_secret.smtp_password

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.feed_notifier.google_secret_manager_secret_iam_member.smtp_password_access

  lifecycle {
    destroy = false
  }
}
