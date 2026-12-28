# Destroys KMS key versions that nothing uses any more, once a week. Build and
# push the image as tools/kms-version-cleanup/README.md describes, then pin its
# digest here.
module "kms_version_cleanup" {
  source = "../../modules/kms-version-cleanup"

  project_id     = var.project_id
  project_number = data.google_project.current.number
  region         = var.region
  key_ring_id    = module.security.kms_key_ring_id
  # Controlled publish run 52256773240 from infrastructure a3f0e17c48fb (Go 1.27.5).
  image                 = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/kms-version-cleanup@sha256:44c0611aa16844c8a369b79e4be780be14439894ae0e569a1c4e2647f86838b6"
  notification_channels = [module.monitoring.slack_notification_channel_id]
}
