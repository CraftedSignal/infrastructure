# Download gate for on-prem license holders (CraftedSignal/downloads).
#
# Secret payloads (two GitHub App private keys) are added out of band; Terraform
# owns the secret containers, their IAM and the Cloud Run references, never a
# version. Its registry and release identity live in the shared environment.
module "downloads" {
  count  = var.enable_downloads ? 1 : 0
  source = "../../modules/downloads"

  project_id     = var.project_id
  project_number = data.google_project.current.number
  region         = var.region
  environment    = local.environment
  domain         = var.downloads_domain

  # Empty until the downloads release workflow has published an image; the
  # service, load balancer and DNS record follow the first pinned digest.
  image = var.downloads_container_image

  github_app_id                   = var.downloads_github_app_id
  github_installation_id          = var.downloads_github_installation_id
  licenses_github_app_id          = var.downloads_licenses_github_app_id
  licenses_github_installation_id = var.downloads_licenses_github_installation_id

  secret_rotation_topic     = "projects/${var.project_id}/topics/secret-rotation-prod"
  secret_rotation_next_time = local.secret_rotation_next_time

  security_policy_id      = module.shared_waf.security_policy_id
  ssl_policy_id           = google_compute_ssl_policy.production_modern.id
  public_invocation       = var.downloads_public_invocation
  public_access_tag_value = var.downloads_public_access_tag_value
  notification_channels   = [module.monitoring.slack_notification_channel_id]

  # The Terraform provisioner role gains the Firestore index permissions this
  # module needs in the same change.
  depends_on = [module.security]
}

resource "cloudflare_dns_record" "downloads" {
  count                   = var.enable_downloads && var.downloads_container_image != "" ? 1 : 0
  zone_id                 = var.cloudflare_zone_id
  name                    = var.downloads_domain
  content                 = module.downloads[0].load_balancer_ip
  type                    = "A"
  proxied                 = false
  ttl                     = 300
  include_shadow_metadata = false
}
