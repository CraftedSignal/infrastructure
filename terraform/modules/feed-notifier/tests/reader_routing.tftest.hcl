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
  site_backend_service_id     = "projects/craftedsignal-test/global/backendServices/feed-site-prod"
  reader_backend_service_id   = "projects/craftedsignal-test/global/backendServices/feed-reader-prod"
}

run "prepared_reader_does_not_change_live_routes" {
  command = plan
  assert {
    condition = (
      one(google_compute_url_map.notifier[0].path_matcher).default_service == var.site_backend_service_id &&
      length(one(google_compute_url_map.notifier[0].path_matcher).path_rule) == 0
    )
    error_message = "Reader deployment alone must preserve the old HTML and STIX backend."
  }
}

run "permanent_api_is_independent_of_old_html_and_acknowledgment" {
  command = plan
  variables { reader_api_enabled = true }
  assert {
    condition = (
      google_compute_url_map.notifier[0].default_service == "projects/craftedsignal-test/global/backendServices/feed-notifier-prod" &&
      one(google_compute_url_map.notifier[0].path_matcher).default_service == var.site_backend_service_id &&
      length(one(google_compute_url_map.notifier[0].path_matcher).path_rule) == 1 &&
      alltrue([for rule in one(google_compute_url_map.notifier[0].path_matcher).path_rule :
        rule.service == var.reader_backend_service_id &&
        toset(rule.paths) == toset(["/api/v1/releases/latest", "/api/v1/snapshots/*", "/stix.json", "/stix", "/stix/*"])
      ])
    )
    error_message = "Only API/STIX may use the permanent reader; website acknowledgment remains on the actual HTML default."
  }
}

run "new_html_keeps_permanent_api_backend" {
  command = plan
  variables {
    reader_api_enabled      = true
    site_backend_service_id = "projects/craftedsignal-test/global/backendServices/feed-reader-prod"
  }
  assert {
    condition = (
      one(google_compute_url_map.notifier[0].path_matcher).default_service == var.reader_backend_service_id &&
      alltrue([for rule in one(google_compute_url_map.notifier[0].path_matcher).path_rule : rule.service == var.reader_backend_service_id]) &&
      length(one(google_compute_url_map.notifier[0].path_matcher).path_rule) == 1
    )
    error_message = "HTML promotion must keep the same independently configured permanent API."
  }
}

run "html_rollback_preserves_issued_api_and_stix_urls" {
  command = plan
  variables { reader_api_enabled = true }
  assert {
    condition = (
      one(google_compute_url_map.notifier[0].path_matcher).default_service == "projects/craftedsignal-test/global/backendServices/feed-site-prod" &&
      alltrue([for rule in one(google_compute_url_map.notifier[0].path_matcher).path_rule : rule.service == var.reader_backend_service_id]) &&
      length(one(google_compute_url_map.notifier[0].path_matcher).path_rule) == 1
    )
    error_message = "Restoring old HTML must not remove API/STIX routes or separately acknowledge newer content."
  }
}

run "api_activation_requires_reader" {
  command = plan
  variables {
    reader_api_enabled        = true
    reader_backend_service_id = ""
  }
  expect_failures = [var.reader_api_enabled]
}
