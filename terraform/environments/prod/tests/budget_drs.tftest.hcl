mock_provider "google" { override_during = plan }
mock_provider "random" { override_during = plan }
mock_provider "kubernetes" { override_during = plan }
mock_provider "helm" { override_during = plan }
mock_provider "helm" {
  alias           = "application"
  override_during = plan
}
mock_provider "cloudflare" { override_during = plan }
mock_provider "time" { override_during = plan }
variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "unused-test-token"
}

override_module {
  target = module.shared_waf
  outputs = {
    security_policy_id      = "projects/craftedsignal-prod/global/securityPolicies/waf"
    feed_recaptcha_site_key = "existing-key"
  }
}

run "prepared_production_holds_only_external_budget_publisher" {
  command = plan
  variables { budget_publisher_drs = { tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456" } }
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition     = !module.security.budget_publisher_ready
    error_message = "The production module caller must pass the prepared DRS hold to the normal publisher."
  }
}
run "verified_production_releases_normal_budget_publisher" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition     = module.security.budget_publisher_ready
    error_message = "The production caller must release the normal publisher after the guarded transition."
  }
}
