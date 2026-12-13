mock_provider "google" {
  override_during = plan
  mock_resource "google_compute_backend_service" {
    defaults = { id = "projects/craftedsignal-test/global/backendServices/feed-reader-prod" }
  }
  mock_resource "google_service_account" {
    defaults = { email = "feed-reader-prod@craftedsignal-test.iam.gserviceaccount.com" }
  }
  mock_resource "google_project_iam_custom_role" {
    defaults = { id = "projects/craftedsignal-test/roles/feedCatalogReader" }
  }
}

variables {
  project_id         = "craftedsignal-test"
  region             = "europe-west1"
  bucket_name        = "craftedsignal-test-threat-feed-bundles"
  security_policy_id = "projects/craftedsignal-test/global/securityPolicies/waf"
}

run "disabled_reader_exposes_no_backend_or_identity" {
  command = plan
  assert {
    condition     = output.backend_service_id == "" && output.runtime_service_account_email == ""
    error_message = "An unpinned reader cannot create a runtime identity or backend."
  }
  assert {
    condition = (
      length(google_cloud_run_v2_service.reader) == 0 &&
      length(google_compute_backend_service.reader) == 0 &&
      length(google_service_account.reader) == 0 &&
      length(google_storage_bucket_iam_member.reader) == 0
    )
    error_message = "Bootstrap cannot deploy an unreviewed reader or grant storage access."
  }
}

run "pinned_reader_produces_independent_backend_and_identity" {
  command = plan
  variables { image = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  assert {
    condition = (
      output.backend_service_id == "projects/craftedsignal-test/global/backendServices/feed-reader-prod" &&
      output.runtime_service_account_email == "feed-reader-prod@craftedsignal-test.iam.gserviceaccount.com"
    )
    error_message = "A pinned reader requires a dedicated backend and runtime identity."
  }
  assert {
    condition = (
      google_cloud_run_v2_service.reader[0].ingress == "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" &&
      google_cloud_run_v2_service.reader[0].invoker_iam_disabled &&
      google_cloud_run_v2_service.reader[0].deletion_protection &&
      google_cloud_run_v2_service.reader[0].template[0].service_account == output.runtime_service_account_email &&
      google_cloud_run_v2_service.reader[0].template[0].timeout == "60s" &&
      google_cloud_run_v2_service.reader[0].template[0].max_instance_request_concurrency == 8 &&
      google_cloud_run_v2_service.reader[0].template[0].scaling[0].min_instance_count == 0 &&
      google_cloud_run_v2_service.reader[0].template[0].scaling[0].max_instance_count == 5 &&
      google_cloud_run_v2_service.reader[0].template[0].containers[0].command == tolist(["/app/feed-reader"]) &&
      google_cloud_run_v2_service.reader[0].template[0].containers[0].resources[0].limits == tomap({ cpu = "1", memory = "512Mi" }) &&
      google_cloud_run_v2_service.reader[0].template[0].containers[0].startup_probe[0].http_get[0].path == "/_health" &&
      tomap({ for env in google_cloud_run_v2_service.reader[0].template[0].containers[0].env : env.name => env.value }) == tomap({ FEED_BUCKET = var.bucket_name, FEED_ORIGIN = "https://feed.craftedsignal.io" })
    )
    error_message = "The dedicated reader must have explicit command, bounded capacity, stable origin and LB-only ingress."
  }
  assert {
    condition = (
      google_compute_backend_service.reader[0].security_policy == var.security_policy_id &&
      google_compute_backend_service.reader[0].cdn_policy[0].cache_mode == "USE_ORIGIN_HEADERS" &&
      google_compute_backend_service.reader[0].cdn_policy[0].serve_while_stale == 0 &&
      !google_compute_backend_service.reader[0].cdn_policy[0].negative_caching &&
      google_compute_backend_service.reader[0].cdn_policy[0].cache_key_policy[0].include_query_string &&
      toset(google_compute_backend_service.reader[0].custom_response_headers) == toset(["Access-Control-Allow-Origin: *"])
    )
    error_message = "API origin failures must not become stale or negatively cached success; retain versioned query keys and existing CORS."
  }
  assert {
    condition = (
      toset(google_project_iam_custom_role.reader[0].permissions) == toset(["storage.objects.get"]) &&
      google_storage_bucket_iam_member.reader[0].role == google_project_iam_custom_role.reader[0].id &&
      google_storage_bucket_iam_member.reader[0].member == "serviceAccount:${output.runtime_service_account_email}" &&
      google_storage_bucket_iam_member.reader[0].condition[0].expression == join(" || ", flatten([
        for namespace in ["feed", "web"] : [
          "resource.name.startsWith('projects/_/buckets/${var.bucket_name}/objects/public-catalog/${namespace}/objects/sha256/')",
          "resource.name.startsWith('projects/_/buckets/${var.bucket_name}/objects/public-catalog/${namespace}/snapshots/sha256/')",
          "resource.name == 'projects/_/buckets/${var.bucket_name}/objects/public-catalog/${namespace}/head/current.json'",
        ]
      ]))
    )
    error_message = "The reader may get only approved immutable feed/web trees and exact current heads, never list/write or operation/control records."
  }
}

run "mutable_image_is_rejected" {
  command = plan
  variables { image = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot:latest" }
  expect_failures = [var.image]
}

run "foreign_image_is_rejected" {
  command = plan
  variables { image = "ghcr.io/foreign/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  expect_failures = [var.image]
}

run "malformed_digest_is_rejected" {
  command = plan
  variables { image = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:abc" }
  expect_failures = [var.image]
}
