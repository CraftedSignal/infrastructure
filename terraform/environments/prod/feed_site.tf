variable "feed_site_image" {
  type        = string
  default     = "europe-west1-docker.pkg.dev/craftedsignal-prod/feed-site/feed-site@sha256:f676da213495ca4742c4859fe657d6117284d985c62dcfebc800b897052644c7"
  description = "Bootstrap image for the enabled static site; protected site releases own later image updates."
}

variable "feed_site_activate_tls" {
  type        = bool
  default     = true
  description = "Enable only after both Certificate Manager certificates are ACTIVE."
}

variable "feed_site_activate_dns" {
  type        = bool
  default     = true
  description = "Cut over feed DNS only after image, host routing and TLS were verified directly against the LB."
}

module "feed_site" {
  source = "../../modules/feed-site"

  project_id                      = var.project_id
  region                          = var.region
  image                           = var.feed_site_image
  runtime_service_account_email   = module.threat_feed_storage.site_runtime_service_account_email
  publisher_service_account_email = module.threat_feed_storage.site_publisher_service_account_email
  scanner_service_account_email   = "sa-runtime-security@${var.shared_project_id}.iam.gserviceaccount.com"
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

# Existing feed A record is imported under this address for an in-place cutover.
# Retire the other three legacy Pages A records only after LB/TLS health checks.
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

# Deploy and verify the reader before independently activating public routes.
variable "feed_reader_image" {
  type        = string
  default     = ""
  description = "Verified immutable canonical threat-bot image containing /app/feed-reader; empty disables deployment."
}

variable "feed_reader_activate_api" {
  type        = bool
  default     = false
  description = "Activate permanent API/STIX routes only after the complete catalog and public reader have been verified."
  validation {
    condition     = !var.feed_reader_activate_api || var.feed_reader_image != ""
    error_message = "Permanent API activation requires a verified reader image."
  }
}

variable "feed_reader_activate_web" {
  type        = bool
  default     = false
  description = "Promote the reader to website default only after a genuine rendered web snapshot is verified."
  validation {
    condition     = !var.feed_reader_activate_web || (var.feed_reader_activate_api && var.feed_reader_image != "")
    error_message = "Website activation requires a verified reader image and permanent API activation."
  }
}

module "feed_reader" {
  source = "../../modules/feed-reader"

  project_id         = var.project_id
  region             = var.region
  bucket_name        = module.threat_feed_storage.bucket_name
  image              = var.feed_reader_image
  security_policy_id = module.shared_waf.security_policy_id
}

output "feed_host_routing" {
  description = "Actual website default and permanent API/STIX routes for promotion and rollback proof."
  value       = module.feed_notifier.feed_host_routing
}
