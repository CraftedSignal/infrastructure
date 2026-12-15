mock_provider "google" {
  override_during = plan
}
override_resource {
  target          = google_recaptcha_enterprise_key.reporting
  override_during = plan
  values = {
    name = "score-only-site-key"
  }
}
override_resource {
  target          = google_project.reporting
  override_during = plan
  values = {
    number = "987654321098"
  }
}
override_resource {
  target          = google_service_account.collector
  override_during = plan
  values = {
    email = "query-converter-reports@craftedsignal-converter-test.iam.gserviceaccount.com"
  }
}
variables {
  project_id      = "craftedsignal-converter-test"
  org_id          = "123456789012"
  billing_account = "ABCDEF-123456-ABCDEF"
  report_readers  = ["group:query-reports@example.com"]
}

run "bootstrap_keeps_reporting_disabled" {
  command = plan
  assert {
    condition     = length(google_cloud_run_v2_service.collector) == 0 && length(google_cloud_run_domain_mapping.collector) == 0 && length(google_org_policy_policy.reporting_ingress) == 0
    error_message = "No image pin means no running endpoint, domain mapping or public-ingress exception."
  }
  assert {
    condition     = output.frontend.REPORT_ENDPOINT == "" && output.frontend.BOT_SITE_KEY == ""
    error_message = "Unready reporting must stay disabled in the static build."
  }
  assert {
    condition = (
      google_storage_bucket.reports.project == var.project_id &&
      google_storage_bucket.reports.name == "${var.project_id}-reports" &&
      google_storage_bucket.reports.location == "EUROPE-WEST1" &&
      google_storage_bucket.reports.storage_class == "STANDARD" &&
      google_storage_bucket.reports.uniform_bucket_level_access &&
      google_storage_bucket.reports.public_access_prevention == "enforced" &&
      !google_storage_bucket.reports.force_destroy &&
      !google_storage_bucket.reports.versioning[0].enabled &&
      google_storage_bucket.reports.soft_delete_policy[0].retention_duration_seconds == 0 &&
      length(google_storage_bucket.reports.lifecycle_rule) == 1 &&
      one(one(google_storage_bucket.reports.lifecycle_rule).action).type == "Delete" &&
      one(one(google_storage_bucket.reports.lifecycle_rule).condition).age == 30
    )
    error_message = "Raw reports require a regional private unversioned bucket with 30-day deletion, no forced destruction and explicitly disabled soft delete."
  }
}

run "enabled_endpoint_uses_native_mapping_and_same_site_origin" {
  command = plan
  variables {
    container_image = "europe-west1-docker.pkg.dev/craftedsignal-converter-test/query-converter-reports/collector@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }
  assert {
    condition     = google_cloud_run_v2_service.collector[0].ingress == "INGRESS_TRAFFIC_ALL" && !google_cloud_run_v2_service.collector[0].default_uri_disabled
    error_message = "Native domain mapping requires public Cloud Run ingress with the default URI enabled."
  }
  assert {
    condition = (
      google_project_service.reporting["orgpolicy.googleapis.com"].project == var.project_id &&
      google_org_policy_policy.reporting_ingress[0].parent == "projects/987654321098" &&
      google_org_policy_policy.reporting_ingress[0].name == "projects/987654321098/policies/run.allowedIngress" &&
      !google_org_policy_policy.reporting_ingress[0].spec[0].inherit_from_parent &&
      length(google_org_policy_policy.reporting_ingress[0].spec[0].rules) == 1 &&
      toset(google_org_policy_policy.reporting_ingress[0].spec[0].rules[0].values[0].allowed_values) == toset(["all"])
    )
    error_message = "Only the dedicated project's numbered run.allowedIngress policy may permit exactly all ingress; ancestor/prod/shared policies remain untouched."
  }
  assert {
    condition     = google_cloud_run_domain_mapping.collector[0].name == "query-reports.craftedsignal.io" && google_cloud_run_domain_mapping.collector[0].location == "europe-west1" && google_cloud_run_domain_mapping.collector[0].spec[0].route_name == google_cloud_run_v2_service.collector[0].name && google_cloud_run_domain_mapping.collector[0].spec[0].certificate_mode == "AUTOMATIC"
    error_message = "Use the free native mapping and its managed certificate in the supported region."
  }
  assert {
    condition     = google_recaptcha_enterprise_key.reporting.web_settings[0].integration_type == "SCORE" && toset(google_recaptcha_enterprise_key.reporting.web_settings[0].allowed_domains) == toset(["convert.craftedsignal.io"]) && length(google_recaptcha_enterprise_key.reporting.waf_settings) == 0
    error_message = "Use a score-only key for the exact custom frontend domain, with no WAF challenge integration."
  }
  assert {
    condition     = !contains(keys(google_project_service.reporting), "compute.googleapis.com") && one([for e in google_cloud_run_v2_service.collector[0].template[0].containers[0].env : e.value if e.name == "ALLOWED_ORIGINS"]) == "https://convert.craftedsignal.io" && one([for e in google_cloud_run_v2_service.collector[0].template[0].containers[0].env : e.value if e.name == "REPORT_HOST"]) == "query-reports.craftedsignal.io"
    error_message = "Do not enable the paid Compute edge API, and bind the collector to the exact sibling HTTPS domains."
  }
  assert {
    condition     = google_logging_project_bucket_config.reports.retention_days == 30 && google_logging_project_exclusion.reports_default.filter == google_logging_project_sink.reports.filter
    error_message = "Store small report metadata pointers for 30 days in a single private logging destination."
  }
  assert {
    condition = (
      google_project_service.reporting["storage.googleapis.com"].project == var.project_id &&
      google_storage_bucket_iam_member.collector_reports.bucket == google_storage_bucket.reports.name &&
      google_storage_bucket_iam_member.collector_reports.member == "serviceAccount:${google_service_account.collector.email}" &&
      google_storage_bucket_iam_member.collector_reports.role == "roles/storage.objectCreator" &&
      toset([for reader in google_storage_bucket_iam_member.report_readers : reader.member]) == var.report_readers &&
      alltrue([for reader in google_storage_bucket_iam_member.report_readers : reader.bucket == google_storage_bucket.reports.name && reader.role == "roles/storage.objectViewer"]) &&
      one([for e in google_cloud_run_v2_service.collector[0].template[0].containers[0].env : e.value if e.name == "REPORT_BUCKET"]) == google_storage_bucket.reports.name
    )
    error_message = "Only the collector may create raw report objects; explicit report_readers may view them, and REPORT_BUCKET must use this private bucket."
  }
  assert {
    condition = (
      google_cloud_run_v2_service.collector[0].template[0].max_instance_request_concurrency == 1 &&
      google_cloud_run_v2_service.collector[0].template[0].scaling[0].min_instance_count == 0 &&
      google_cloud_run_v2_service.collector[0].template[0].scaling[0].max_instance_count == 1 &&
      google_cloud_run_v2_service.collector[0].template[0].timeout == "15s" &&
      google_cloud_run_v2_service.collector[0].template[0].containers[0].resources[0].limits == tomap({ cpu = "1", memory = "256Mi" }) &&
      google_cloud_run_v2_service.collector[0].template[0].containers[0].image == var.container_image
    )
    error_message = "Keep one bounded report parse per 1 CPU/256 MiB instance, scale zero-to-one, a 15-second timeout and the immutable image pin."
  }
  assert {
    condition     = output.frontend.REPORT_ENDPOINT == "https://query-reports.craftedsignal.io/v1/reports" && output.frontend.BOT_SITE_KEY == "score-only-site-key"
    error_message = "Only public reporting configuration is provided to the frontend."
  }
}

run "reject_mutable_image" {
  command = plan
  variables {
    container_image = "europe-west1-docker.pkg.dev/craftedsignal-converter-test/query-converter-reports/collector:latest"
  }
  expect_failures = [var.container_image]
}
