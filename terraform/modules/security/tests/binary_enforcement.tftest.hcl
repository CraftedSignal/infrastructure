mock_provider "google" {
  override_during = plan
}

variables {
  project_id                            = "craftedsignal-test"
  project_number                        = "123456789012"
  region                                = "europe-west1"
  environment                           = "prod"
  workload_identity_pool_name           = "projects/123456789012/locations/global/workloadIdentityPools/github-actions"
  allowed_policy_member_domains         = ["C0123456789"]
  binary_authorization_enforcement_mode = "ENFORCED_BLOCK_AND_AUDIT_LOG"
  binary_authorization_approved_images = [
    "docker.io/temporalio/server@sha256:2796f5d67fb5632771afe1fd13ae14d8ad1dddb2e56c8dedc6bf128b85cd448d",
  ]
}

run "blocking_policy_preserves_system_and_exact_vendor_images" {
  command = plan

  assert {
    condition = (
      google_binary_authorization_policy.policy.global_policy_evaluation_mode == "ENABLE" &&
      google_binary_authorization_policy.policy.default_admission_rule[0].enforcement_mode == "ENFORCED_BLOCK_AND_AUDIT_LOG" &&
      google_binary_authorization_policy.policy.default_admission_rule[0].evaluation_mode == "REQUIRE_ATTESTATION" &&
      length(google_binary_authorization_policy.policy.default_admission_rule[0].require_attestations_by) == 1 &&
      contains(google_binary_authorization_policy.policy.default_admission_rule[0].require_attestations_by, google_binary_authorization_attestor.build.name)
    )
    error_message = "Blocking admission must require attestations while preserving Google's managed system-image policy."
  }

  assert {
    condition = contains([
      for pattern in google_binary_authorization_policy.policy.admission_whitelist_patterns : pattern.name_pattern
    ], "docker.io/temporalio/server@sha256:2796f5d67fb5632771afe1fd13ae14d8ad1dddb2e56c8dedc6bf128b85cd448d")
    error_message = "Reviewed vendor exceptions must match only the exact approved immutable image digest."
  }
}

run "vendor_wildcards_are_rejected" {
  command = plan

  variables {
    binary_authorization_approved_images = ["docker.io/temporalio/**"]
  }

  expect_failures = [var.binary_authorization_approved_images]
}

run "tag_and_digest_policy_patterns_are_rejected" {
  command = plan

  variables {
    binary_authorization_approved_images = [
      "docker.io/temporalio/admin-tools@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754",
      "temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754",
    ]
  }

  expect_failures = [var.binary_authorization_approved_images]
}

run "mutable_vendor_tags_are_rejected" {
  command = plan

  variables {
    binary_authorization_approved_images = ["temporalio/admin-tools:1.32.2"]
  }

  expect_failures = [var.binary_authorization_approved_images]
}

run "fully_qualified_tag_and_digest_patterns_are_rejected" {
  command = plan

  variables {
    binary_authorization_approved_images = ["docker.io/temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754"]
  }

  expect_failures = [var.binary_authorization_approved_images]
}

run "wildcards_with_a_digest_are_rejected" {
  command = plan

  variables {
    binary_authorization_approved_images = ["temporalio/*:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754"]
  }

  expect_failures = [var.binary_authorization_approved_images]
}
