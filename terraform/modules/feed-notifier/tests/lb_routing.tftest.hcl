mock_provider "google" {
  override_during = plan
  mock_resource "google_compute_backend_service" {
    defaults = { id = "projects/craftedsignal-test/global/backendServices/feed-notifier-prod" }
  }
}

variables {
  project_id                  = "craftedsignal-test"
  environment                 = "prod"
  gmail_subject               = "operator@example.com"
  image                       = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/notifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  smtp_from                   = "CraftedSignal <noreply@example.com>"
  site_origin                 = "https://feed.craftedsignal.io"
  service_url                 = "https://notify.craftedsignal.io"
  domain                      = "notify.craftedsignal.io"
  create_firestore            = false
  public_invocation           = false
  shared_security_policy_id   = "projects/craftedsignal-test/global/securityPolicies/waf"
  external_recaptcha_site_key = "existing-key"
}

run "default_routing_preserves_notifier" {
  command = plan
  assert {
    condition = (
      google_compute_url_map.notifier[0].default_service == "projects/craftedsignal-test/global/backendServices/feed-notifier-prod" &&
      length(google_compute_url_map.notifier[0].host_rule) == 0 &&
      length(google_compute_target_https_proxy.notifier[0].ssl_certificates) == 1
    )
    error_message = "Preparing site hosting must preserve the notifier default backend and its classic certificate."
  }
}

run "site_host_isolated_and_classic_rollback_certificate_retained" {
  command = plan
  variables {
    site_backend_service_id = "projects/craftedsignal-test/global/backendServices/feed-site-prod"
    certificate_map         = "//certificatemanager.googleapis.com/projects/craftedsignal-test/locations/global/certificateMaps/feed-and-notify-prod"
  }
  assert {
    condition = (
      google_compute_url_map.notifier[0].default_service == "projects/craftedsignal-test/global/backendServices/feed-notifier-prod" &&
      toset(one(google_compute_url_map.notifier[0].host_rule).hosts) == toset(["feed.craftedsignal.io"]) &&
      one(google_compute_url_map.notifier[0].path_matcher).default_service == "projects/craftedsignal-test/global/backendServices/feed-site-prod" &&
      google_compute_target_https_proxy.notifier[0].certificate_map == var.certificate_map &&
      length(google_compute_target_https_proxy.notifier[0].ssl_certificates) == 1
    )
    error_message = "The site route must match only the feed host, while notify remains the default and its prior certificate remains available for rollback."
  }
}
