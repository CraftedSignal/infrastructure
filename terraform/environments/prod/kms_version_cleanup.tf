# Destroys KMS key versions that nothing uses any more, once a week. Build and
# push the image as tools/kms-version-cleanup/README.md describes, then pin its
# digest here.
module "kms_version_cleanup" {
  source = "../../modules/kms-version-cleanup"

  project_id     = var.project_id
  project_number = data.google_project.current.number
  region         = var.region
  key_ring_id    = module.security.kms_key_ring_id
  # Controlled publish run 50796262299 from infrastructure 28b92c2d0654 (Go 1.27.5).
  image                 = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/kms-version-cleanup@sha256:27e5bbf1c2507afc0a05fd8dba5767469eb8c3208a73412d1e3a740dbe402ac8"
  notification_channels = [module.monitoring.slack_notification_channel_id]
}
