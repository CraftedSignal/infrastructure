# gcp-infrastructure/terraform/modules/kms-version-cleanup/main.tf
#
# Destroys Cloud KMS key versions that nothing uses any more, once a week.
# Cloud KMS keeps (and bills) every rotated version until it's destroyed, and
# leaves it to us to prove a version is unused first. tools/kms-version-cleanup
# describes how the job proves it.

resource "google_service_account" "cleanup" {
  project      = var.project_id
  account_id   = "kms-version-cleanup"
  display_name = "KMS version cleanup"
  description  = "Destroys Cloud KMS key versions that nothing uses any more"
}

# Destroying versions is limited to the key ring.
resource "google_project_iam_custom_role" "destroy" {
  project     = var.project_id
  role_id     = "kmsVersionCleanup"
  title       = "KMS version cleanup"
  description = "List keys, their versions and who can use them, and destroy versions"
  permissions = [
    "cloudkms.cryptoKeys.list",
    "cloudkms.cryptoKeys.getIamPolicy",
    "cloudkms.cryptoKeyVersions.list",
    "cloudkms.cryptoKeyVersions.destroy",
    "cloudkms.keyRings.getIamPolicy",
  ]
}

resource "google_kms_key_ring_iam_member" "destroy" {
  key_ring_id = var.key_ring_id
  role        = google_project_iam_custom_role.destroy.id
  member      = "serviceAccount:${google_service_account.cleanup.email}"
}

# Reading what each version still protects: metadata only, never secret
# payloads or object contents.
resource "google_project_iam_custom_role" "inventory" {
  project     = var.project_id
  role_id     = "kmsVersionCleanupInventory"
  title       = "KMS version cleanup inventory"
  description = "List the data that Cloud KMS key versions protect"
  permissions = [
    "resourcemanager.projects.getIamPolicy",
    "cloudsql.instances.list",
    "cloudsql.backupRuns.list",
    "secretmanager.secrets.list",
    "secretmanager.versions.list",
    "storage.buckets.list",
    "storage.objects.list",
  ]
}

resource "google_project_iam_member" "inventory" {
  project = var.project_id
  role    = google_project_iam_custom_role.inventory.id
  member  = "serviceAccount:${google_service_account.cleanup.email}"
}

resource "google_cloud_run_v2_job" "cleanup" {
  project             = var.project_id
  name                = "kms-version-cleanup"
  location            = var.region
  deletion_protection = false

  template {
    template {
      service_account = google_service_account.cleanup.email
      max_retries     = 0
      timeout         = "900s"

      containers {
        image = var.image

        env {
          name  = "PROJECT_ID"
          value = var.project_id
        }
        env {
          name  = "PROJECT_NUMBER"
          value = var.project_number
        }
        env {
          name  = "KEY_RING"
          value = var.key_ring_id
        }
        env {
          name  = "MIN_RETIRED_DAYS"
          value = tostring(var.min_retired_days)
        }

        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }
      }
    }
  }

  depends_on = [
    google_kms_key_ring_iam_member.destroy,
    google_project_iam_member.inventory,
  ]
}

resource "google_cloud_run_v2_job_iam_member" "scheduler" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.cleanup.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.cleanup.email}"
}

resource "google_cloud_scheduler_job" "cleanup" {
  project          = var.project_id
  region           = var.region
  name             = "kms-version-cleanup"
  description      = "Runs the kms-version-cleanup Cloud Run job."
  schedule         = "0 6 * * 1"
  time_zone        = "UTC"
  attempt_deadline = "60s"

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${google_cloud_run_v2_job.cleanup.id}:run"

    oauth_token {
      service_account_email = google_service_account.cleanup.email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }

  depends_on = [google_cloud_run_v2_job_iam_member.scheduler]
}

# Every destruction gets announced, whoever requested it, while the 30-day
# scheduled-destruction window still allows a restore.
resource "google_monitoring_alert_policy" "version_destroy_scheduled" {
  display_name = "KMS Key Version Scheduled for Destruction"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "DestroyCryptoKeyVersion called"
    condition_matched_log {
      filter = <<-EOT
        protoPayload.serviceName="cloudkms.googleapis.com"
        AND protoPayload.methodName="DestroyCryptoKeyVersion"
      EOT

      label_extractors = {
        "version"   = "EXTRACT(protoPayload.resourceName)"
        "principal" = "EXTRACT(protoPayload.authenticationInfo.principalEmail)"
      }
    }
  }

  notification_channels = var.notification_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "1800s"
  }

  documentation {
    content   = <<-EOT
      ## KMS Key Version Scheduled for Destruction

      **Version:** $${log.extracted_label.version}
      **Requested by:** $${log.extracted_label.principal}

      The version is destroyed for good 30 days after this alert. If anything
      still needs it, restore it before then:
      `gcloud kms keys versions restore VERSION --key KEY --keyring KEY_RING --location LOCATION`

      The kms-version-cleanup job logs why it considered the version unused.
    EOT
    mime_type = "text/markdown"
  }
}

resource "google_monitoring_alert_policy" "cleanup_failed" {
  display_name = "KMS Version Cleanup Failed"
  project      = var.project_id
  combiner     = "OR"

  conditions {
    display_name = "kms-version-cleanup logged an error"
    condition_matched_log {
      filter = <<-EOT
        resource.type="cloud_run_job"
        AND resource.labels.job_name="${google_cloud_run_v2_job.cleanup.name}"
        AND severity>=ERROR
      EOT

      # Cloud Run platform errors do not have jsonPayload.error. Keep them
      # covered without splitting one failed execution into two incidents.
    }
  }

  notification_channels = var.notification_channels

  alert_strategy {
    notification_prompts = ["OPENED"]
    notification_rate_limit {
      period = "3600s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = <<-EOT
      ## KMS Version Cleanup Failed

      The job keeps every version of a key it couldn't check, so nothing was
      destroyed by mistake, but unused versions stay billed until it runs
      cleanly again.

      Check the [job's logs](https://console.cloud.google.com/logs/viewer?project=${var.project_id}&advancedFilter=${urlencode("resource.type=\"cloud_run_job\"\nresource.labels.job_name=\"${google_cloud_run_v2_job.cleanup.name}\"\nresource.labels.location=\"${var.region}\"")}) for the application error or Cloud Run execution failure.
    EOT
    mime_type = "text/markdown"
  }
}
