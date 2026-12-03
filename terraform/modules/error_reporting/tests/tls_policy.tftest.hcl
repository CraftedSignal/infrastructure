mock_provider "google" {
  override_during = plan
}

variables {
  project_id                   = "craftedsignal-test"
  environment                  = "prod"
  container_image              = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/error-reporting@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  ed25519_private_keys         = "test-key"
  slack_webhook_url            = "https://hooks.example.com/test"
  slack_webhook_token_revision = "1"
  domain                       = "reporting.example.com"
  ssl_policy_id                = "projects/craftedsignal-test/global/sslPolicies/craftedsignal-modern"
}

run "public_proxy_uses_tls_policy" {
  command = plan

  assert {
    condition     = google_compute_target_https_proxy.function[0].ssl_policy == "projects/craftedsignal-test/global/sslPolicies/craftedsignal-modern"
    error_message = "The public error-reporting proxy must require the shared production TLS policy."
  }
}
