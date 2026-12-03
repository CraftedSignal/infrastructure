mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = {
      email = "downloads-prod@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/downloads-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }
}

variables {
  project_id                      = "craftedsignal-test"
  project_number                  = "123456789012"
  environment                     = "prod"
  image                           = "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  domain                          = "downloads.example.com"
  github_app_id                   = "1000001"
  github_installation_id          = "2000001"
  licenses_github_app_id          = "1000002"
  licenses_github_installation_id = "2000002"
  security_policy_id              = "projects/craftedsignal-test/global/securityPolicies/craftedsignal-waf-prod"
  notification_channels           = ["projects/craftedsignal-test/notificationChannels/1"]
}

run "initial_image_is_applied" {
  command = apply

  assert {
    condition     = google_cloud_run_v2_service.downloads[0].template[0].containers[0].image == "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    error_message = "The initial revision must use the configured image digest."
  }
}

run "changed_image_is_planned" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }

  assert {
    condition     = google_cloud_run_v2_service.downloads[0].template[0].containers[0].image == "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    error_message = "Changing the configured image digest must plan a revision using that digest."
  }
}

run "tag_only_image_is_rejected" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads:latest"
  }

  expect_failures = [var.image]
}

run "short_digest_is_rejected" {
  command = plan

  variables {
    image = "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads@sha256:abcd"
  }

  expect_failures = [var.image]
}

run "non_numeric_app_id_is_rejected" {
  command = plan

  variables {
    github_app_id = "TODO"
  }

  expect_failures = [var.github_app_id]
}
