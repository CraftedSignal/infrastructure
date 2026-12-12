mock_provider "google" {
  override_during = plan
  mock_resource "google_compute_global_address" {
    defaults = { address = "198.51.100.10" }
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

run "notifier_without_site_does_not_add_an_http_listener" {
  command = plan
  assert {
    condition = (
      length(google_compute_url_map.site_http_redirect) == 0 &&
      length(google_compute_target_http_proxy.site_redirect) == 0 &&
      length(google_compute_global_forwarding_rule.site_http_redirect) == 0
    )
    error_message = "The site migration must not change existing notifier-only listeners."
  }
}

run "site_http_preserves_host_path_and_query_when_redirecting_to_https" {
  command = plan
  override_resource {
    target          = google_compute_url_map.site_http_redirect[0]
    override_during = plan
    values          = { id = "projects/craftedsignal-test/global/urlMaps/feed-site-http-redirect-prod" }
  }
  override_resource {
    target          = google_compute_target_http_proxy.site_redirect[0]
    override_during = plan
    values          = { id = "projects/craftedsignal-test/global/targetHttpProxies/feed-site-http-redirect-prod" }
  }
  variables { site_backend_service_id = "projects/craftedsignal-test/global/backendServices/feed-site-prod" }
  assert {
    condition = (
      google_compute_url_map.site_http_redirect[0].default_url_redirect[0].https_redirect &&
      !google_compute_url_map.site_http_redirect[0].default_url_redirect[0].strip_query &&
      google_compute_url_map.site_http_redirect[0].default_url_redirect[0].redirect_response_code == "MOVED_PERMANENTLY_DEFAULT" &&
      google_compute_url_map.site_http_redirect[0].default_url_redirect[0].host_redirect == null &&
      google_compute_url_map.site_http_redirect[0].default_url_redirect[0].path_redirect == null &&
      google_compute_url_map.site_http_redirect[0].default_url_redirect[0].prefix_redirect == null &&
      google_compute_target_http_proxy.site_redirect[0].url_map == google_compute_url_map.site_http_redirect[0].id &&
      google_compute_global_forwarding_rule.site_http_redirect[0].ip_address == "198.51.100.10" &&
      google_compute_global_forwarding_rule.site_http_redirect[0].port_range == "80" &&
      google_compute_global_forwarding_rule.site_http_redirect[0].target == google_compute_target_http_proxy.site_redirect[0].id &&
      google_compute_global_forwarding_rule.notifier[0].port_range == "443"
    )
    error_message = "HTTP must redirect to the same HTTPS host/path/query on the existing IP while preserving the TLS listener."
  }
}
