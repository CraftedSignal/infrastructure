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

run "committed_stage_three_releases_only_verified_budget_publisher" {
  command = plan
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition = var.budget_publisher_drs == null ? false : (
      var.budget_publisher_drs.publisher_evidence == null ? false : alltrue([
        var.budget_publisher_drs.tag_key_id == "tagKeys/281476308084482",
        var.budget_publisher_drs.tag_value_id == "tagValues/281484573403509",
        var.budget_publisher_drs.migration_evidence.enforced_at == "2026-12-21T20:51:28.944060Z",
        var.budget_publisher_drs.migration_evidence.verified_at == "2026-12-21T21:11:43.375328Z",
        var.budget_publisher_drs.migration_evidence.sha256 == "6758bfc15568e8ce562d97bfb556b83b36f005be5417189d13c445cc40038f9e",
        var.budget_publisher_drs.publisher_evidence.enforced_at == "2026-12-21T21:29:15.302801Z",
        var.budget_publisher_drs.publisher_evidence.verified_at == "2026-12-21T21:45:40.318473Z",
        var.budget_publisher_drs.publisher_evidence.sha256 == "a08bef2f5aac01b28f4ca0f5e944a52a807e8f9e22accdf6f2dc7430a1d33920",
        module.security.budget_publisher_ready,
      ])
    )
    error_message = "The committed stage3 input must retain the guard receipt and bind the independently propagated legacy override before publisher readiness."
  }
}

run "explicit_stage_two_overrides_legacy_but_holds_publisher" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/281476308084482", tag_value_id = "tagValues/281484573403509"
      migration_evidence = {
        enforced_at = "2026-12-21T20:51:28.944060Z", verified_at = "2026-12-21T21:11:43.375328Z"
        sha256      = "6758bfc15568e8ce562d97bfb556b83b36f005be5417189d13c445cc40038f9e"
      }
    }
  }
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition = var.budget_publisher_drs == null ? false : (
      var.budget_publisher_drs.migration_evidence == null ? false : alltrue([
        var.budget_publisher_drs.tag_key_id == "tagKeys/281476308084482",
        var.budget_publisher_drs.tag_value_id == "tagValues/281484573403509",
        var.budget_publisher_drs.migration_evidence.enforced_at == "2026-12-21T20:51:28.944060Z",
        var.budget_publisher_drs.migration_evidence.verified_at == "2026-12-21T21:11:43.375328Z",
        var.budget_publisher_drs.migration_evidence.sha256 == "6758bfc15568e8ce562d97bfb556b83b36f005be5417189d13c445cc40038f9e",
        var.budget_publisher_drs.publisher_evidence == null,
        !module.security.budget_publisher_ready,
      ])
    )
    error_message = "The explicit stage2 input must bind the actual qualified guard receipt and keep publisher delivery held for legacy propagation."
  }
}

run "explicit_stage_one_uses_native_topic_tag_without_migration" {
  command = plan
  variables { budget_publisher_drs = { tag_key_id = "tagKeys/281476308084482", tag_value_id = "tagValues/281484573403509" } }
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition = var.budget_publisher_drs == null ? false : alltrue([
      var.budget_publisher_drs.tag_key_id == "tagKeys/281476308084482",
      var.budget_publisher_drs.tag_value_id == "tagValues/281484573403509",
      var.budget_publisher_drs.migration_evidence == null,
      !module.security.budget_publisher_ready,
    ])
    error_message = "The explicit production stage1 input must use the native immutable topic tag IDs, with no legacy migration evidence."
  }
}

run "explicit_null_production_keeps_unprepared_legacy_behavior" {
  command = plan
  variables { budget_publisher_drs = null }
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition     = module.security.budget_publisher_ready
    error_message = "An explicitly unprepared caller must preserve the reusable module's existing legacy behavior."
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
run "verified_production_legacy_override_holds_normal_budget_publisher" {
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
    condition     = !module.security.budget_publisher_ready
    error_message = "The production caller must hold the publisher while the newly overridden legacy policy propagates."
  }
}
run "verified_production_legacy_propagation_releases_normal_budget_publisher" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
      publisher_evidence = {
        enforced_at = "2026-12-21T18:16:00Z", verified_at = "2026-12-21T18:31:00Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  plan_options { target = [module.error_reporting, module.security.google_org_policy_policy.allowed_policy_member_domains] }
  assert {
    condition     = module.security.budget_publisher_ready
    error_message = "The normal publisher may proceed only after an independent propagated legacy-override bookend."
  }
}
