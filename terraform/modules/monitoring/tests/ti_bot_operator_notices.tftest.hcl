mock_provider "google" { override_during = plan }

variables {
  project_id           = "craftedsignal-test"
  region               = "europe-west1"
  storage_kms_key_id   = "projects/craftedsignal-test/locations/europe-west1/keyRings/test/cryptoKeys/test"
  environment          = "prod"
  app_domain           = "app.example.com"
  slack_channel        = "#alerts-test"
  slack_token          = "test-token"
  slack_token_revision = "1"
}

# Two Threat Bot errors ask for a decision and reached the channel with the
# general runbook, which lists credentials and model configuration: a batch
# answer that waits for an operator (two notifications for one hold) and a
# widely reported CVE without a published brief. Each now has its own notice.
# The ways the split can fail: such an error still reaches the general policy
# and is sent twice; an error reaches no policy because the general policy
# leaves out more than the notices select; the two errors of one hold open two
# incidents; a notice prints a placeholder that Monitoring cannot fill in; a
# notice is too long for Slack to deliver or carries more links than a
# notification holds; an extracted number or time stops the policy from
# notifying; or a notice does not name what the reader has to run.
run "ti_bot_operator_errors_have_one_notice_each" {
  command = plan

  assert {
    condition = alltrue([
      for message in [
        "terminal batch output requires manual review",
        "batch requests require review; inference blocked",
      ] : can(regex(local.ti_bot_batch_review_msgs, message))
    ])
    error_message = "Both errors of a batch hold must reach the batch notice."
  }

  assert {
    condition = alltrue([
      for message in [
        "scraper error",
        "batch job failed",
        "terminal batch output requires manual review; retrying",
        "widely reported CVE has no published brief: CVE-2099-0001",
      ] : !can(regex(local.ti_bot_batch_review_msgs, message))
    ])
    error_message = "The batch notice must take the two hold errors and no other error."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.ti_bot_batch_review.conditions[0].condition_matched_log[0].filter, "${local.ti_bot_error_log}\nAND jsonPayload.msg=~\"${local.ti_bot_batch_review_msgs}\"") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].filter, "AND NOT jsonPayload.msg=~\"${local.ti_bot_batch_review_msgs}\"") &&
      strcontains(google_monitoring_alert_policy.ti_bot_unbriefed_cve.conditions[0].condition_matched_log[0].filter, "${local.ti_bot_error_log}\nAND jsonPayload.error_class=\"${local.ti_bot_unbriefed_cve_class}\"") &&
      strcontains(google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].filter, "AND NOT jsonPayload.error_class=\"${local.ti_bot_unbriefed_cve_class}\"") &&
      startswith(google_monitoring_alert_policy.ti_bot_errors.conditions[0].condition_matched_log[0].filter, local.ti_bot_error_log)
    )
    error_message = "The general policy must leave out exactly what a notice selects, from the same set of error entries: otherwise an error is sent twice or not at all."
  }

  assert {
    condition     = google_monitoring_alert_policy.ti_bot_batch_review.conditions[0].condition_matched_log[0].label_extractors == tomap({ reason = "EXTRACT(jsonPayload.reason)" })
    error_message = "The two errors of one hold share only their reason; any other extracted field opens a second incident."
  }

  assert {
    condition = alltrue([
      for extractor in values(google_monitoring_alert_policy.ti_bot_unbriefed_cve.conditions[0].condition_matched_log[0].label_extractors) :
      can(regex("^EXTRACT\\(jsonPayload\\.(cve|source|item_states|held_drafts)\\)$", extractor))
    ])
    error_message = "Extract text fields of the unbriefed-CVE error only: a number or a time can stop the policy from notifying."
  }
}

run "ti_bot_operator_notices_can_be_delivered_and_acted_on" {
  command = plan

  assert {
    condition = alltrue(flatten([
      for policy in [google_monitoring_alert_policy.ti_bot_batch_review, google_monitoring_alert_policy.ti_bot_unbriefed_cve] : [
        for placeholder in regexall("\\$\\{([^}]+)\\}", policy.documentation[0].content) :
        contains([for label in keys(policy.conditions[0].condition_matched_log[0].label_extractors) : "log.extracted_label.${label}"], placeholder[0])
      ]
    ]))
    error_message = "Every placeholder in a notice must be a label its condition extracts; anything else is printed as it stands or as null."
  }

  assert {
    condition = alltrue([
      for policy in [google_monitoring_alert_policy.ti_bot_batch_review, google_monitoring_alert_policy.ti_bot_unbriefed_cve] :
      length(policy.documentation[0].content) < 2400 && length(regexall("\\]\\(https://", policy.documentation[0].content)) <= 3
    ])
    error_message = "Slack omits a notification above 3,000 characters and a notification holds at most three links."
  }

  assert {
    condition = (
      strcontains(google_monitoring_alert_policy.ti_bot_batch_review.documentation[0].content, "${local.ti_bot_cli} efficiency") &&
      strcontains(google_monitoring_alert_policy.ti_bot_batch_review.documentation[0].content, "--reconcile-job") &&
      strcontains(google_monitoring_alert_policy.ti_bot_batch_review.documentation[0].content, "--abandon") &&
      strcontains(google_monitoring_alert_policy.ti_bot_batch_review.documentation[0].content, "database backup") &&
      strcontains(google_monitoring_alert_policy.ti_bot_unbriefed_cve.documentation[0].content, "$${log.extracted_label.held_drafts}") &&
      strcontains(google_monitoring_alert_policy.ti_bot_unbriefed_cve.documentation[0].content, "${local.ti_bot_cli} drafts show") &&
      strcontains(google_monitoring_alert_policy.ti_bot_unbriefed_cve.documentation[0].content, "drafts approve --publish") &&
      strcontains(google_monitoring_alert_policy.ti_bot_unbriefed_cve.documentation[0].content, "drafts reject")
    )
    error_message = "Each notice must name what the reader runs: the held requests and both ways to settle them, or the held draft and both decisions about it."
  }

  assert {
    condition = alltrue([
      for policy in [google_monitoring_alert_policy.ti_bot_batch_review, google_monitoring_alert_policy.ti_bot_unbriefed_cve] :
      policy.alert_strategy[0].notification_rate_limit[0].period == google_monitoring_alert_policy.ti_bot_errors.alert_strategy[0].notification_rate_limit[0].period &&
      policy.alert_strategy[0].auto_close == google_monitoring_alert_policy.ti_bot_errors.alert_strategy[0].auto_close
    ])
    error_message = "A notice of its own must not change when the error is sent: the same rate limit and closing time as the general policy."
  }
}
