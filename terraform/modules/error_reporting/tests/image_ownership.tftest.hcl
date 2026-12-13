mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = {
      name  = "projects/craftedsignal-test/serviceAccounts/runtime@craftedsignal-test.iam.gserviceaccount.com"
      email = "runtime@craftedsignal-test.iam.gserviceaccount.com"
    }
  }
  mock_resource "google_cloud_run_v2_service" {
    defaults = { uri = "https://runtime.example.com" }
  }
}

variables {
  project_id                   = "craftedsignal-test"
  environment                  = "prod"
  container_image              = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/ingestor@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  ed25519_private_keys         = "unused-test-key"
  slack_webhook_url            = "https://hooks.example.com/test"
  slack_webhook_token_revision = "1"
}

run "establish_existing_image" {
  command = apply
}

run "terraform_image_pin_changes_update_the_ingestor" {
  command = plan

  variables {
    container_image = "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/ingestor@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  }

  assert {
    condition     = google_cloud_run_v2_service.ingest.template[0].containers[0].image == "europe-west1-docker.pkg.dev/craftedsignal-test/runtime/ingestor@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    error_message = "The ingestor must plan the newly committed Terraform image pin even when an older image already exists in state."
  }

  assert {
    condition = (
      length(google_cloud_run_v2_service.ingest.traffic) == 1 &&
      google_cloud_run_v2_service.ingest.traffic[0].type == "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST" &&
      google_cloud_run_v2_service.ingest.traffic[0].percent == 100 &&
      (google_cloud_run_v2_service.ingest.traffic[0].revision == null || google_cloud_run_v2_service.ingest.traffic[0].revision == "")
    )
    error_message = "The updated image must receive all ingestor traffic through LATEST instead of retaining a historical revision pin."
  }

}
