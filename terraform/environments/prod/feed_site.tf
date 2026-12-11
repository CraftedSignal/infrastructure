variable "feed_site_image" {
  type        = string
  default     = ""
  description = "Digest-pinned static feed image; empty bootstraps registry and DNS certificates only."
}

variable "feed_site_activate_tls" {
  type        = bool
  default     = false
  description = "Enable only after both Certificate Manager certificates are ACTIVE."
}

variable "feed_site_activate_dns" {
  type        = bool
  default     = false
  description = "Cut over feed DNS only after image, host routing and TLS were verified directly against the LB."
}

module "feed_site" {
  source = "../../modules/feed-site"

  project_id                      = var.project_id
  region                          = var.region
  image                           = var.feed_site_image
  runtime_service_account_email   = module.threat_feed_storage.site_runtime_service_account_email
  publisher_service_account_email = module.threat_feed_storage.site_publisher_service_account_email
  security_policy_id              = module.shared_waf.security_policy_id
}

resource "cloudflare_dns_record" "feed_site_authorization" {
  for_each                = module.feed_site.dns_authorizations
  zone_id                 = var.cloudflare_zone_id
  name                    = trimsuffix(each.value.name, ".")
  content                 = trimsuffix(each.value.data, ".")
  type                    = each.value.type
  proxied                 = false
  ttl                     = 300
  include_shadow_metadata = false
}

# Existing feed CNAME must be imported under this address at cutover so the
# switch is an in-place update and rollback preserves its original target.
resource "cloudflare_dns_record" "feed_site" {
  count                   = var.feed_site_activate_dns ? 1 : 0
  zone_id                 = var.cloudflare_zone_id
  name                    = "feed.craftedsignal.io"
  content                 = module.feed_notifier.global_ip
  type                    = "A"
  proxied                 = false
  ttl                     = 300
  include_shadow_metadata = false
}
