mock_provider "google" {
  override_during = plan
  mock_resource "google_iam_workload_identity_pool" {
    defaults = { name = "projects/123/locations/global/workloadIdentityPools/threat-feed-build" }
  }
}

variables {
  project_id                      = "craftedsignal-test"
  region                          = "europe-west1"
  publisher_service_account_email = "ti-bot@craftedsignal-test.iam.gserviceaccount.com"
  github_repository_id            = "1234567890"
}

run "immutable_feed_objects_are_private_and_prefix_scoped" {
  command = plan
  assert {
    condition = (
      google_storage_bucket.bundles.public_access_prevention == "enforced" &&
      google_storage_bucket.bundles.uniform_bucket_level_access &&
      !google_storage_bucket.bundles.force_destroy &&
      google_storage_bucket.bundles.versioning[0].enabled &&
      length(google_storage_bucket.bundles.lifecycle_rule) == 0
    )
    error_message = "Durable feed objects must stay private and cannot expire or be force-deleted."
  }
  assert {
    condition = (
      toset([for binding in google_storage_bucket_iam_member.publisher : binding.role]) == toset(["roles/storage.objectCreator", "roles/storage.objectViewer"]) &&
      alltrue([for binding in google_storage_bucket_iam_member.publisher : binding.member == "serviceAccount:ti-bot@craftedsignal-test.iam.gserviceaccount.com" && strcontains(binding.condition[0].expression, "/objects/objects/sha256/")]) &&
      google_storage_bucket_iam_member.reader.role == "roles/storage.objectViewer" &&
      strcontains(google_storage_bucket_iam_member.reader.condition[0].expression, "/objects/objects/sha256/")
    )
    error_message = "Only the runtime publisher may create objects; both identities are limited to immutable feed objects."
  }
}

run "github_reader_trust_is_immutable_and_release_only" {
  command = plan
  assert {
    condition = alltrue([for value in [
      "assertion.repository == 'CraftedSignal/threat-feed'",
      "assertion.repository_id == '1234567890'",
      "assertion.repository_owner_id == '217312886'",
      "assertion.ref == 'refs/heads/main'",
      "assertion.workflow_ref == 'CraftedSignal/threat-feed/.github/workflows/release.yml@refs/heads/main' && assertion.event_name in ['push', 'workflow_dispatch']",
      "assertion.workflow_ref == 'CraftedSignal/threat-feed/.github/workflows/site.yml@refs/heads/main' && assertion.event_name in ['push', 'workflow_dispatch', 'schedule']"
    ] : strcontains(google_iam_workload_identity_pool_provider.github[0].attribute_condition, value)])
    error_message = "WIF must reject repository recreation, PRs, forks, tags and unrelated workflows."
  }
  assert {
    condition = (
      google_service_account_iam_member.release_threat_feed[0].role == "roles/iam.workloadIdentityUser" &&
      endswith(google_service_account_iam_member.release_threat_feed[0].member, "/attribute.workflow_ref/CraftedSignal/threat-feed/.github/workflows/release.yml@refs/heads/main")
    )
    error_message = "Release may impersonate only the dedicated reader."
  }
}

run "unconfigured_repository_never_trusts_github" {
  command = plan
  variables { github_repository_id = "" }
  assert {
    condition = (
      length(google_iam_workload_identity_pool_provider.github) == 0 &&
      length(google_service_account_iam_member.release) == 0 &&
      length(google_service_account_iam_member.site_publish) == 0 &&
      length(google_service_account_iam_member.release_threat_feed) == 0 &&
      length(google_service_account_iam_member.site_publish_threat_feed) == 0
    )
    error_message = "No GitHub trust may exist until the immutable repository ID is supplied."
  }
}

run "site_publisher_reads_segments_but_only_creates_snapshots" {
  command = plan
  assert {
    condition = (
      google_storage_bucket_iam_member.site_publisher["roles/storage.objectCreator"].condition[0].expression == local.site_condition &&
      strcontains(google_storage_bucket_iam_member.site_publisher["roles/storage.objectViewer"].condition[0].expression, "/objects/objects/sha256/") &&
      strcontains(google_storage_bucket_iam_member.site_publisher["roles/storage.objectViewer"].condition[0].expression, "/objects/site-snapshots/") &&
      endswith(google_service_account_iam_member.site_publish_threat_feed[0].member, "/attribute.workflow_ref/CraftedSignal/threat-feed/.github/workflows/site.yml@refs/heads/main")
    )
    error_message = "Site build may read immutable feed objects, but object creation stays exclusively with the runtime publisher and snapshot creation stays with the build identity."
  }
}

# Production plans may not delete or replace a managed resource, and an IAM
# member cannot change in place. The bindings Terraform created while the
# repository was named threat-feed-live therefore keep their exact members, and
# the provider condition is what stops that name from ever being admitted.
run "repository_rename_keeps_existing_bindings_in_place" {
  command = plan

  assert {
    condition = (
      endswith(google_service_account_iam_member.release[0].member, "/attribute.workflow_ref/CraftedSignal/threat-feed-live/.github/workflows/release.yml@refs/heads/main") &&
      endswith(google_service_account_iam_member.site_publish[0].member, "/attribute.workflow_ref/CraftedSignal/threat-feed-live/.github/workflows/site.yml@refs/heads/main") &&
      google_service_account_iam_member.release[0].role == "roles/iam.workloadIdentityUser" &&
      google_service_account_iam_member.site_publish[0].role == "roles/iam.workloadIdentityUser"
    )
    error_message = "The bindings recorded in production state must stay byte-identical; a changed member is a replacement, which the production plan safety check rejects."
  }

  assert {
    condition = (
      strcontains(google_iam_workload_identity_pool_provider.github[0].attribute_condition, "assertion.repository == 'CraftedSignal/threat-feed' &&") &&
      !strcontains(google_iam_workload_identity_pool_provider.github[0].attribute_condition, "threat-feed-live")
    )
    error_message = "The retained threat-feed-live bindings must stay unreachable: the provider may admit only CraftedSignal/threat-feed."
  }
}
