module "threat_feed_storage" {
  source = "../../modules/threat-feed-storage"

  project_id                      = var.project_id
  region                          = var.region
  publisher_service_account_email = module.security.ti_bot_service_account_email
  github_repository_id            = "1493288276"
}
