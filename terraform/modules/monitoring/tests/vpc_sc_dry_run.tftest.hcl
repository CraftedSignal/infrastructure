mock_provider "google" {
  override_during = plan
}

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-prod"
  slack_token          = "test-token"
  slack_token_revision = "1"
  notification_channels = [
    "projects/craftedsignal-test/notificationChannels/existing",
  ]
}

run "vpc_sc_dry_run_monitoring_is_opt_in" {
  command = plan

  assert {
    condition     = length(google_logging_metric.vpc_sc_dry_run_violations) == 0 && length(google_monitoring_alert_policy.vpc_sc_dry_run_violations) == 0
    error_message = "VPC Service Controls dry-run monitoring must remain disabled unless the caller opts in."
  }
}

run "dry_run_collection_does_not_page_by_default" {
  command = plan

  variables {
    enable_vpc_sc_dry_run_monitoring = true
  }

  assert {
    condition     = length(google_logging_metric.vpc_sc_dry_run_violations) == 1
    error_message = "VPC Service Controls dry-run evidence collection must remain enabled."
  }

  assert {
    condition     = length(google_monitoring_alert_policy.vpc_sc_dry_run_violations) == 0
    error_message = "Collecting dry-run evidence must not implicitly page on every observed violation."
  }
}

run "dry_run_alerting_requires_explicit_opt_in" {
  command = plan

  variables {
    enable_vpc_sc_dry_run_monitoring = true
    enable_vpc_sc_dry_run_alerting   = true
  }

  assert {
    condition = alltrue([
      strcontains(google_logging_metric.vpc_sc_dry_run_violations[0].filter, "log_id(\"cloudaudit.googleapis.com/policy\")"),
      strcontains(google_logging_metric.vpc_sc_dry_run_violations[0].filter, "severity=ERROR"),
      strcontains(google_logging_metric.vpc_sc_dry_run_violations[0].filter, "protoPayload.metadata.\"@type\"=\"type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata\""),
      strcontains(google_logging_metric.vpc_sc_dry_run_violations[0].filter, "protoPayload.metadata.dryRun=true"),
    ])
    error_message = "The log metric must count only VPC Service Controls dry-run policy errors."
  }

  assert {
    condition     = google_logging_metric.vpc_sc_dry_run_violations[0].metric_descriptor[0].metric_kind == "DELTA" && google_logging_metric.vpc_sc_dry_run_violations[0].metric_descriptor[0].value_type == "INT64"
    error_message = "Dry-run violations must use a DELTA INT64 counter metric."
  }

  assert {
    condition = (
      google_monitoring_alert_policy.vpc_sc_dry_run_violations[0].conditions[0].condition_threshold[0].threshold_value == 0 &&
      google_monitoring_alert_policy.vpc_sc_dry_run_violations[0].conditions[0].condition_threshold[0].comparison == "COMPARISON_GT" &&
      google_monitoring_alert_policy.vpc_sc_dry_run_violations[0].conditions[0].condition_threshold[0].aggregations[0].per_series_aligner == "ALIGN_SUM" &&
      google_monitoring_alert_policy.vpc_sc_dry_run_violations[0].conditions[0].condition_threshold[0].aggregations[0].cross_series_reducer == "REDUCE_SUM"
    )
    error_message = "Any positive dry-run violation count must open one production alert."
  }

  assert {
    condition     = toset(google_monitoring_alert_policy.vpc_sc_dry_run_violations[0].notification_channels) == toset(["projects/craftedsignal-test/notificationChannels/existing"])
    error_message = "The VPC Service Controls alert must reuse the caller's existing notification channels."
  }

  assert {
    condition     = google_monitoring_alert_policy.vpc_sc_dry_run_violations[0].alert_strategy[0].auto_close == "86400s"
    error_message = "Dry-run violation incidents must remain open for human review for up to 24 hours."
  }
}

run "dry_run_alerting_requires_collection" {
  command = plan

  variables {
    enable_vpc_sc_dry_run_alerting = true
  }

  expect_failures = [var.enable_vpc_sc_dry_run_alerting]
}
