mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = {
      email = "feed-notifier-prod@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/feed-notifier-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  mock_data "google_secret_manager_secret_version" {
    defaults = {
      secret_data = "mock-dispatch-token"
    }
  }
}

variables {
  project_id       = "craftedsignal-test"
  environment      = "prod"
  gmail_subject    = "operator@example.com"
  image            = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  smtp_from        = "CraftedSignal <noreply@example.com>"
  site_origin      = "https://feed.example.com"
  service_url      = "https://notifier.example.com"
  create_firestore = false
}

run "initial_image_is_applied" {
  command = apply

  assert {
    condition     = google_cloud_run_v2_service.notifier.template[0].containers[0].image == "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    error_message = "The initial notifier revision must use the configured image digest."
  }
}

run "changed_image_is_planned" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }

  assert {
    condition     = google_cloud_run_v2_service.notifier.template[0].containers[0].image == "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    error_message = "Changing the configured image digest must plan a notifier revision using that digest."
  }
}

run "tag_only_image_is_rejected" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier:latest"
  }

  expect_failures = [var.image]
}

run "short_digest_is_rejected" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:abcd"
  }

  expect_failures = [var.image]
}

run "uppercase_digest_is_rejected" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier@sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
  }

  expect_failures = [var.image]
}

run "tag_with_digest_is_accepted" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier:release@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }

  assert {
    condition     = google_cloud_run_v2_service.notifier.template[0].containers[0].image == "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/feed-notifier:release@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    error_message = "A descriptive tag may accompany the immutable image digest."
  }
}
