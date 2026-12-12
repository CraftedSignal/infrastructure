mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = {
      name  = "projects/craftedsignal-prod/serviceAccounts/test@craftedsignal-prod.iam.gserviceaccount.com"
      email = "test@craftedsignal-prod.iam.gserviceaccount.com"
    }
  }
  mock_resource "google_project_iam_custom_role" {
    defaults = { id = "projects/craftedsignal-prod/roles/feedCatalogReader" }
  }
}
mock_provider "random" {}
mock_provider "kubernetes" {}
mock_provider "helm" {}
mock_provider "helm" { alias = "application" }
mock_provider "cloudflare" {}
mock_provider "time" {
  mock_resource "time_static" {
    defaults = { rfc3339 = "2026-12-12T00:00:00Z" }
  }
}

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "unused-test-token"
}

override_module {
  target = module.feed_site
  outputs = {
    backend_service_id = "projects/craftedsignal-prod/global/backendServices/feed-site-prod"
    certificate_map    = "//certificatemanager.googleapis.com/projects/craftedsignal-prod/locations/global/certificateMaps/feed"
  }
}

override_module {
  target = module.shared_waf
  outputs = {
    security_policy_id      = "projects/craftedsignal-prod/global/securityPolicies/waf"
    feed_recaptcha_site_key = "existing-key"
  }
}

run "defaults_keep_live_html_and_reader_disabled" {
  command = apply
  plan_options { target = [module.feed_notifier, module.feed_reader] }
  assert {
    condition = (
      var.feed_reader_image == "" && !var.feed_reader_activate_api && !var.feed_reader_activate_web &&
      module.feed_reader.backend_service_id == "" &&
      output.feed_host_routing.default_service == module.feed_site.backend_service_id &&
      length(output.feed_host_routing.path_rules) == 0
    )
    error_message = "The default production plan must preserve existing HTML and leave the reader disabled."
  }
}

run "api_cutover_keeps_html_fallback" {
  command = apply
  variables {
    feed_reader_image        = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    feed_reader_activate_api = true
  }
  plan_options { target = [module.feed_notifier, module.feed_reader] }
  assert {
    condition = (
      output.feed_host_routing.default_service == module.feed_site.backend_service_id &&
      length(output.feed_host_routing.path_rules) == 1 &&
      alltrue([for rule in output.feed_host_routing.path_rules : rule.service == module.feed_reader.backend_service_id])
    )
    error_message = "API activation must wire the permanent reader while keeping HTML on the existing site."
  }
}

run "web_cutover_is_independent" {
  command = apply
  variables {
    feed_reader_image        = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    feed_reader_activate_api = true
    feed_reader_activate_web = true
  }
  plan_options { target = [module.feed_notifier, module.feed_reader] }
  assert {
    condition = (
      output.feed_host_routing.default_service == module.feed_reader.backend_service_id &&
      length(output.feed_host_routing.path_rules) == 1
    )
    error_message = "Verified website promotion must use the reader without removing permanent API routes."
  }
}

run "api_activation_requires_image" {
  command = plan
  variables { feed_reader_activate_api = true }
  plan_options { target = [module.feed_notifier, module.feed_reader] }
  expect_failures = [var.feed_reader_activate_api]
}

run "web_activation_requires_api" {
  command = plan
  variables {
    feed_reader_image        = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    feed_reader_activate_web = true
  }
  plan_options { target = [module.feed_notifier, module.feed_reader] }
  expect_failures = [var.feed_reader_activate_web]
}
