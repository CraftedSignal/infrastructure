# Destroys KMS key versions that nothing uses any more, once a week. Build and
# push the image as tools/kms-version-cleanup/README.md describes, then pin its
# digest here.
module "kms_version_cleanup" {
  source = "../../modules/kms-version-cleanup"

  project_id     = var.project_id
  project_number = data.google_project.current.number
  region         = var.region
  key_ring_id    = module.security.kms_key_ring_id
  # Built locally from infrastructure d7d8e2e9d53 on 2026-11-16.
  image                 = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/kms-version-cleanup@sha256:dc2d27a9268af334ec02cdb347c9eb22f52c6438b0df7261e1527883873a1924"
  notification_channels = [module.monitoring.slack_notification_channel_id]
}
