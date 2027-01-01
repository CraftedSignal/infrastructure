mock_provider "google" { override_during = plan }

variables {
  project_id                      = "craftedsignal-test"
  region                          = "europe-west1"
  runtime_service_account_email   = "threat-feed-site@craftedsignal-test.iam.gserviceaccount.com"
  publisher_service_account_email = "threat-feed-site-publisher@craftedsignal-test.iam.gserviceaccount.com"
  security_policy_id              = "projects/craftedsignal-test/global/securityPolicies/waf"
  scanner_service_account_email   = "sa-runtime-security@craftedsignal-shared-test.iam.gserviceaccount.com"
}

run "bootstrap_only_prepares_registry_and_both_dns_certificates" {
  command = plan
  assert {
    condition = (
      length(google_cloud_run_v2_service.site) == 0 &&
      length(google_compute_backend_service.site) == 0 &&
      google_certificate_manager_certificate_map_entry.default.matcher == "PRIMARY" &&
      toset(keys(google_certificate_manager_certificate.hosts)) == toset(["feed", "notify"]) &&
      alltrue([for auth in google_certificate_manager_dns_authorization.hosts : auth.type == "PER_PROJECT_RECORD"])
    )
    error_message = "Bootstrap cannot expose an unreviewed image or lose notify TLS while preparing feed TLS."
  }
}

run "reviewed_image_is_behind_waf_and_scoped_release_identity" {
  command = plan
  variables { image = "europe-west1-docker.pkg.dev/craftedsignal-test/feed-site/feed-site@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  assert {
    condition = (
      google_cloud_run_v2_service.site[0].ingress == "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" &&
      google_cloud_run_v2_service.site[0].traffic[0].type == "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST" &&
      google_cloud_run_v2_service.site[0].traffic[0].percent == 100 &&
      google_cloud_run_v2_service.site[0].template[0].scaling[0].min_instance_count == 0 &&
      google_cloud_run_v2_service.site[0].template[0].scaling[0].max_instance_count == 5 &&
      google_cloud_run_v2_service.site[0].template[0].containers[0].ports[0].container_port == 8080 &&
      google_compute_backend_service.site[0].security_policy == "projects/craftedsignal-test/global/securityPolicies/waf" &&
      google_compute_backend_service.site[0].enable_cdn &&
      toset(google_compute_backend_service.site[0].custom_response_headers) == toset(["Access-Control-Allow-Origin: *"]) &&
      google_compute_backend_service.site[0].cdn_policy[0].cache_mode == "USE_ORIGIN_HEADERS"
    )
    error_message = "The public site must use the WAF/LB, bounded scaling and origin cache policy."
  }
  assert {
    condition = (
      toset(google_project_iam_custom_role.site_release.permissions) == toset(["run.services.get", "run.services.update"]) &&
      google_artifact_registry_repository_iam_member.publisher.role == "roles/artifactregistry.writer" &&
      google_service_account_iam_member.publisher_act_as.service_account_id == "projects/craftedsignal-test/serviceAccounts/threat-feed-site@craftedsignal-test.iam.gserviceaccount.com" &&
      google_service_account_iam_member.publisher_act_as.member == "serviceAccount:threat-feed-site-publisher@craftedsignal-test.iam.gserviceaccount.com"
    )
    error_message = "The publisher can update only its service and impersonate only its runtime identity."
  }
}

run "runtime_scanner_can_pull_the_served_image_read_only" {
  command = plan
  override_resource {
    target          = google_artifact_registry_repository.site
    override_during = plan
    values          = { name = "projects/craftedsignal-test/locations/europe-west1/repositories/feed-site" }
  }
  assert {
    condition = (
      google_artifact_registry_repository_iam_member.scanner.role == "roles/artifactregistry.reader" &&
      google_artifact_registry_repository_iam_member.scanner.member == "serviceAccount:sa-runtime-security@craftedsignal-shared-test.iam.gserviceaccount.com" &&
      google_artifact_registry_repository_iam_member.scanner.repository == "projects/craftedsignal-test/locations/europe-west1/repositories/feed-site"
    )
    error_message = "The runtime scanner must be able to read the site image repository, and only read it, or every scan reports this image as unscanned."
  }
}

run "site_images_of_old_publications_are_removed" {
  command = plan
  assert {
    condition = (
      !google_artifact_registry_repository.site.cleanup_policy_dry_run &&
      anytrue([for policy in google_artifact_registry_repository.site.cleanup_policies :
      policy.action == "DELETE" && one(policy.condition).tag_state == "ANY" && one(policy.condition).older_than == "604800s"])
    )
    error_message = "Every publication pushes the complete site under its own tag; a rule for untagged images alone never frees anything."
  }
  assert {
    condition = (
      anytrue([for policy in google_artifact_registry_repository.site.cleanup_policies :
      policy.action == "KEEP" && try(one(policy.condition).tag_prefixes == tolist(["bootstrap-"]), false)]) &&
      anytrue([for policy in google_artifact_registry_repository.site.cleanup_policies :
      policy.action == "KEEP" && try(one(policy.most_recent_versions).keep_count >= 60, false)])
    )
    error_message = "The bootstrap image that Terraform pins and the served image must survive, also when nothing was published for a week."
  }
}
