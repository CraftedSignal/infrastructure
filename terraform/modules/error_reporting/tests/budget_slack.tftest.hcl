mock_provider "google" {
  override_during = plan
  mock_resource "google_cloud_run_v2_service" {
    defaults = { uri = "https://ingestor.example.run.app" }
  }
  mock_resource "google_service_account" {
    defaults = { email = "budget-alerts-push-prod@craftedsignal-test.iam.gserviceaccount.com" }
  }
  override_resource {
    target = google_project_iam_custom_role.budget_topic_configurator[0]
    values = { id = "projects/craftedsignal-test/roles/billingBudgetTopicConfig" }
  }
}
variables {
  project_id                   = "craftedsignal-test"
  environment                  = "prod"
  container_image              = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/error-reporting@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  ed25519_private_keys         = "test-key"
  slack_webhook_url            = "https://hooks.example.com/test"
  slack_webhook_token_revision = "1"
  domain                       = "reporting.example.com"
  budget_notifications = {
    billing_account_id           = "ABCDEF-123456-ABCDEF"
    budget_id                    = "00000000-0000-0000-0000-000000000001"
    configurator_service_account = "terraform-shared@shared-test.iam.gserviceaccount.com"
  }
}
run "budget_delivery_is_authenticated_and_scope_limited" {
  command = plan
  assert {
    condition = alltrue([
      google_pubsub_subscription.budget_slack[0].push_config[0].push_endpoint == "https://ingestor.example.run.app/budget-alerts",
      google_pubsub_subscription.budget_slack[0].push_config[0].oidc_token[0].audience == "https://reporting.example.com",
      google_pubsub_subscription.budget_slack[0].push_config[0].oidc_token[0].service_account_email == google_service_account.budget_push[0].email,
      contains(google_cloud_run_v2_service.ingest.custom_audiences, "https://reporting.example.com"),
      google_cloud_run_v2_service_iam_member.budget_push[0].role == "roles/run.invoker",
      google_cloud_run_v2_service_iam_member.budget_push[0].member == "serviceAccount:${google_service_account.budget_push[0].email}",
      google_pubsub_topic_iam_member.budget_publisher[0].role == "roles/pubsub.publisher",
      google_pubsub_topic_iam_member.budget_publisher[0].member == "serviceAccount:billing-budget-alert@system.gserviceaccount.com",
      google_pubsub_topic_iam_member.budget_configurator[0].member == "serviceAccount:terraform-shared@shared-test.iam.gserviceaccount.com",
      google_pubsub_topic_iam_member.budget_publisher[0].topic == google_pubsub_topic.budget_alerts[0].name,
      google_pubsub_topic_iam_member.budget_configurator[0].topic == google_pubsub_topic.budget_alerts[0].name,
      google_pubsub_topic_iam_member.budget_configurator[0].role == google_project_iam_custom_role.budget_topic_configurator[0].id,
      google_cloud_run_v2_service_iam_member.budget_push[0].name == google_cloud_run_v2_service.ingest.name,
      toset(google_project_iam_custom_role.budget_topic_configurator[0].permissions) == toset(["pubsub.topics.get", "pubsub.topics.getIamPolicy", "pubsub.topics.setIamPolicy"]),
    ])
    error_message = "Budget push delivery must authenticate one dedicated principal and restrict publisher/configurator access to its topic and existing service."
  }
  assert {
    condition = { for setting in google_cloud_run_v2_service.ingest.template[0].containers[0].env : setting.name => setting.value if startswith(setting.name, "BUDGET_") } == {
      BUDGET_PUBSUB_AUDIENCE        = "https://reporting.example.com"
      BUDGET_PUBSUB_SERVICE_ACCOUNT = google_service_account.budget_push[0].email
      BUDGET_PUBSUB_SUBSCRIPTION    = "projects/craftedsignal-test/subscriptions/billing-budget-alerts-slack-prod"
      BUDGET_BILLING_ACCOUNT_ID     = "ABCDEF-123456-ABCDEF"
      BUDGET_ID                     = "00000000-0000-0000-0000-000000000001"
    }
    error_message = "The handler allowlist must exactly match the configured subscription, principal, custom audience, billing account and existing budget."
  }
}

run "missing_budget_identity_is_rejected" {
  command = plan
  variables {
    budget_notifications = {
      billing_account_id           = "ABCDEF-123456-ABCDEF"
      budget_id                    = ""
      configurator_service_account = "terraform-shared@shared-test.iam.gserviceaccount.com"
    }
  }
  expect_failures = [var.budget_notifications]
}

run "prepared_drs_waits_without_removing_budget_delivery_resources" {
  command = plan
  variables {
    budget_notifications = {
      billing_account_id           = "ABCDEF-123456-ABCDEF"
      budget_id                    = "00000000-0000-0000-0000-000000000001"
      configurator_service_account = "terraform-shared@shared-test.iam.gserviceaccount.com"
      publisher_ready              = false
    }
  }
  assert {
    condition = alltrue([
      length(google_pubsub_topic_iam_member.budget_publisher) == 0,
      length(google_pubsub_topic.budget_alerts) == 1,
      length(google_pubsub_topic_iam_member.budget_configurator) == 1,
      length(google_project_iam_custom_role.budget_topic_configurator) == 1,
      length(google_service_account.budget_push) == 1,
      length(google_cloud_run_v2_service_iam_member.budget_push) == 1,
      length(google_pubsub_subscription.budget_slack) == 1,
    ])
    error_message = "Preparing DRS must hold only the external publisher binding and retain all budget delivery/configuration resources."
  }
}
