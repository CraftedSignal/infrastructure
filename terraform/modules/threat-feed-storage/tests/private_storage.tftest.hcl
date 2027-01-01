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
      alltrue(flatten([for rule in google_storage_bucket.bundles.lifecycle_rule : [for condition in rule.condition : condition.matches_prefix == tolist(["site-snapshots/"])]]))
    )
    error_message = "Durable feed objects must stay private and cannot expire or be force-deleted."
  }
  assert {
    condition = (
      length(google_storage_bucket.bundles.lifecycle_rule) == 1 &&
      one([for action in one(google_storage_bucket.bundles.lifecycle_rule).action : action.type]) == "Delete" &&
      one([for condition in one(google_storage_bucket.bundles.lifecycle_rule).condition : condition.age]) == 7
    )
    error_message = "Site snapshots are full copies of the website for every publication; without an age limit the bucket grows by about 15 GiB a day."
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

# The publisher removes feed objects that the published tree stopped
# referencing. It gets exactly two permissions for that and nothing else:
# listing, which Cloud Storage can only grant for a whole bucket, and deletion,
# which stays confined to the feed-object prefix.
run "publisher_prunes_only_feed_objects" {
  command = plan

  assert {
    condition = (
      toset(google_project_iam_custom_role.object_lister.permissions) == toset(["storage.objects.list"]) &&
      toset(google_project_iam_custom_role.object_pruner.permissions) == toset(["storage.objects.delete"]) &&
      google_project_iam_custom_role.object_lister.role_id == "threatFeedObjectLister" &&
      google_project_iam_custom_role.object_pruner.role_id == "threatFeedObjectPruner"
    )
    error_message = "Pruning roles must carry one permission each: reading, creating or changing objects is granted elsewhere or not at all."
  }

  assert {
    condition = (
      google_storage_bucket_iam_member.publisher_prune.member == "serviceAccount:ti-bot@craftedsignal-test.iam.gserviceaccount.com" &&
      google_storage_bucket_iam_member.publisher_prune.role == "projects/craftedsignal-test/roles/threatFeedObjectPruner" &&
      google_storage_bucket_iam_member.publisher_prune.condition[0].expression == "resource.name.startsWith('projects/_/buckets/craftedsignal-test-threat-feed-bundles/objects/objects/sha256/')"
    )
    error_message = "Only the runtime publisher may delete, and only below the feed-object prefix: site snapshots must stay out of reach."
  }

  assert {
    condition = (
      google_storage_bucket_iam_member.publisher_list.member == "serviceAccount:ti-bot@craftedsignal-test.iam.gserviceaccount.com" &&
      google_storage_bucket_iam_member.publisher_list.role == "projects/craftedsignal-test/roles/threatFeedObjectLister" &&
      length(google_storage_bucket_iam_member.publisher_list.condition) == 0
    )
    error_message = "Listing is checked on the bucket, so a condition on object names would deny every list request."
  }

  assert {
    condition = (
      toset([for binding in google_storage_bucket_iam_member.publisher : binding.role]) == toset(["roles/storage.objectCreator", "roles/storage.objectViewer"]) &&
      google_storage_bucket_iam_member.reader.role == "roles/storage.objectViewer" &&
      toset([for binding in google_storage_bucket_iam_member.site_publisher : binding.role]) == toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])
    )
    error_message = "No other binding may change: the release reader and the site build identity never delete or list beyond what they had."
  }

  assert {
    condition = (
      google_storage_bucket.bundles.soft_delete_policy[0].retention_duration_seconds >= 604800 &&
      google_storage_bucket.bundles.versioning[0].enabled &&
      alltrue(flatten([for rule in google_storage_bucket.bundles.lifecycle_rule : [for condition in rule.condition : condition.matches_prefix == tolist(["site-snapshots/"])]]))
    )
    error_message = "A pruned object must stay restorable for at least seven days, and nothing but the reference-aware pruner may remove feed objects."
  }
}
