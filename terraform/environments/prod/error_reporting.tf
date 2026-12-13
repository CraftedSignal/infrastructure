# Secret payloads are created and rotated by the error-reporting bootstrap
# process. Cloud Run consumes the existing Secret Manager versions directly.
module "error_reporting" {
  source = "../../modules/error_reporting"

  project_id                   = var.project_id
  region                       = var.region
  environment                  = "prod"
  container_image              = var.error_reporting_container_image
  slack_webhook_url            = module.ephemeral_inputs.error_reporting_slack_webhook
  slack_webhook_token_revision = var.error_reporting_slack_webhook_revision
  slack_channel                = var.slack_channel
  domain                       = "reporting.craftedsignal.io"
  rate_limit_per_minute        = 60
  max_instances                = 10

  budget_notifications = {
    billing_account_id           = var.billing_account_id
    budget_id                    = var.billing_budget_id
    configurator_service_account = "sa-terraform-shared@${var.shared_project_id}.iam.gserviceaccount.com"
  }

  secret_rotation_topic     = "projects/${var.project_id}/topics/secret-rotation-prod"
  secret_rotation_next_time = local.secret_rotation_next_time

  shared_security_policy_id = module.shared_waf.security_policy_id
  ssl_policy_id             = google_compute_ssl_policy.production_modern.id
}

resource "cloudflare_dns_record" "error_reporting" {
  zone_id                 = var.cloudflare_zone_id
  name                    = "reporting.craftedsignal.io"
  content                 = module.error_reporting.load_balancer_ip
  type                    = "A"
  proxied                 = false
  ttl                     = 300
  include_shadow_metadata = false
}
