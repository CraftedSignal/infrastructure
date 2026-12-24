mock_provider "google" { override_during = plan }
variables {
  project_id                    = "craftedsignal-test"
  project_number                = "123456789012"
  region                        = "europe-west1"
  environment                   = "prod"
  workload_identity_pool_name   = "projects/123456789012/locations/global/workloadIdentityPools/github-actions"
  allowed_policy_member_domains = ["C01hqdqol"]
}
run "default_keeps_existing_customer_policy" {
  command = plan
  assert {
    condition = alltrue([
      length(google_org_policy_policy.budget_allowed_members) == 0,
      length(google_org_policy_policy.budget_publisher_guard) == 0,
      google_org_policy_policy.allowed_policy_member_domains.spec[0].rules[0].values[0].allowed_values == tolist(["C01hqdqol"]),
      output.budget_publisher_ready,
      output.budget_publisher_custom_constraint == null,
    ])
    error_message = "The default must preserve the existing customer restriction without activating a budget exception."
  }
}
run "prepared_guards_retain_legacy_restriction" {
  command = plan
  variables { budget_publisher_drs = { tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456" } }
  assert {
    condition = alltrue([
      length(google_org_policy_policy.budget_allowed_members[0].spec[0].rules) == 2,
      google_org_policy_policy.budget_allowed_members[0].spec[0].rules[0].enforce == "FALSE",
      google_org_policy_policy.budget_allowed_members[0].spec[0].rules[0].condition[0].expression == "resource.matchTagId('tagKeys/123', 'tagValues/456')",
      google_org_policy_policy.budget_allowed_members[0].spec[0].rules[1].enforce == "TRUE",
      jsondecode(google_org_policy_policy.budget_allowed_members[0].spec[0].rules[1].parameters).allowedPrincipalSets == ["//cloudresourcemanager.googleapis.com/organizations/635318466516"],
      google_org_policy_policy.budget_publisher_guard[0].name == "projects/craftedsignal-test/policies/custom.budgetPublisherOnly",
      google_org_policy_policy.budget_publisher_guard[0].spec[0].rules[0].enforce == "TRUE",
      google_org_policy_policy.allowed_policy_member_domains.spec[0].rules[0].values[0].allowed_values == tolist(["C01hqdqol"]),
      !output.budget_publisher_ready,
      output.budget_publisher_custom_constraint.name == "organizations/635318466516/customConstraints/custom.budgetPublisherOnly",
      output.budget_publisher_custom_constraint.resourceTypes == ["iam.googleapis.com/AllowPolicy"],
      output.budget_publisher_custom_constraint.methodTypes == ["CREATE", "UPDATE"],
      output.budget_publisher_custom_constraint.actionType == "ALLOW",
    ])
    error_message = "Prepared controls must compose exact topic-tag scoping with an unconditional custom guard while legacy C01 remains enforced."
  }
}
run "verified_migration_replaces_legacy_only_under_guards" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z"
        verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
  assert {
    condition = alltrue([
      google_org_policy_policy.allowed_policy_member_domains.spec[0].rules[0].allow_all == "TRUE",
      length(google_org_policy_policy.allowed_policy_member_domains.spec[0].rules[0].values) == 0,
      length(google_org_policy_policy.budget_allowed_members) == 1,
      google_org_policy_policy.budget_publisher_guard[0].spec[0].rules[0].enforce == "TRUE",
      !output.budget_publisher_ready,
    ])
    error_message = "The permanent legacy override must retain both controls and hold the publisher until the separate legacy-policy propagation bookend."
  }
}
run "short_propagation_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:14:59Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "namespaced_tag_reuse_is_rejected" {
  command = plan
  variables { budget_publisher_drs = { tag_key_id = "635318466516/budget", tag_value_id = "tagValues/456" } }
  expect_failures = [var.budget_publisher_drs]
}
run "wrong_customer_union_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs          = { tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456" }
    allowed_policy_member_domains = ["C01hqdqol", "C04flpe7r"]
  }
  expect_failures = [var.budget_publisher_drs]
}
run "future_verification_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2099-12-21T18:00:00Z", verified_at = "2099-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
  expect_failures = [google_org_policy_policy.allowed_policy_member_domains]
}

run "verified_legacy_propagation_releases_normal_publisher" {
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
  assert {
    condition = alltrue([
      google_org_policy_policy.allowed_policy_member_domains.spec[0].rules[0].allow_all == "TRUE",
      google_org_policy_policy.budget_publisher_guard[0].spec[0].rules[0].enforce == "TRUE",
      output.budget_publisher_ready,
    ])
    error_message = "Only a distinct propagated legacy-override bookend may release the normal publisher under the unchanged guards."
  }
}
run "publisher_without_guard_migration_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      publisher_evidence = {
        enforced_at = "2026-12-21T18:16:00Z", verified_at = "2026-12-21T18:31:00Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_update_before_guard_verification_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
      publisher_evidence = {
        enforced_at = "2026-12-21T18:14:59Z", verified_at = "2026-12-21T18:31:00Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_update_equal_guard_verification_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
      publisher_evidence = {
        enforced_at = "2026-12-21T18:15:00Z", verified_at = "2026-12-21T18:31:00Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_short_propagation_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
      publisher_evidence = {
        enforced_at = "2026-12-21T18:16:00Z", verified_at = "2026-12-21T18:30:59Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_invalid_time_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
      publisher_evidence = {
        enforced_at = "invalid", verified_at = "2026-12-21T18:31:00Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_invalid_hash_is_rejected" {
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
        sha256      = "invalid"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_reused_guard_bookend_is_rejected" {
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
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
  expect_failures = [var.budget_publisher_drs]
}
run "legacy_future_verification_is_rejected" {
  command = plan
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
      publisher_evidence = {
        enforced_at = "2099-12-21T18:16:00Z", verified_at = "2099-12-21T18:31:00Z"
        sha256      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
      }
    }
  }
  expect_failures = [google_org_policy_policy.allowed_policy_member_domains]
}
