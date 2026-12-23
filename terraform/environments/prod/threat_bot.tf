# Threat Bot sends its per-item quality-gate and extraction prompts to Vertex AI
# batch inference, which is billed at half the online rate. Batch jobs read
# their JSONL input from and write their predictions to this bucket. The data is
# public threat intelligence.
#
# A job's output is the only copy of its paid answers until Threat Bot has
# stored each one, which it does when its queue next reaches the item. The
# queue held about 4,000 items in December 2026 and came back to an item about
# once a day, and until CraftedSignal/threat-bot#155 an item that waited behind
# another one did not store its answer at all. With objects deleted after 7 days,
# answers that had been read several times were lost on the eighth day
# (2026-12-23). 30 days leaves room for a long queue or a paused source. Deleted
# objects stay restorable for 7 more days (the bucket's soft delete policy).
resource "google_storage_bucket" "ti_bot_batch" {
  project  = var.project_id
  name     = "${var.project_id}-ti-bot-batch"
  location = var.region

  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  labels = {
    environment = local.environment
    purpose     = "ti-bot-llm-batch"
  }

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age = 30
    }
  }
}

# Threat Bot writes job input and reads job output.
resource "google_storage_bucket_iam_member" "ti_bot_batch_ti_bot" {
  bucket = google_storage_bucket.ti_bot_batch.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${module.security.ti_bot_service_account_email}"
}

# Batch jobs run as the Vertex AI service agent, which reads the input and
# writes the predictions.
resource "google_storage_bucket_iam_member" "ti_bot_batch_vertex_ai" {
  bucket = google_storage_bucket.ti_bot_batch.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform.iam.gserviceaccount.com"
}

# SQLite requires local POSIX filesystem semantics and must remain on Persistent
# Disk. The current PVC predates the retained StorageClass in k8s/threat-bot, so the
# dynamically-provisioned disk is referenced here by its stable GCE disk name. If
# the PVC is deliberately restored/replaced, update these two variables only
# after the replacement disk is bound and verified.
data "google_compute_disk" "ti_bot_data" {
  project = var.project_id
  name    = var.ti_bot_data_disk_name
  zone    = var.ti_bot_data_disk_zone
}

# Daily standard snapshots are incremental. Keeping them in europe-west1 avoids
# inter-region transfer charges and gives the 1 GiB SQLite volume a 24-hour RPO
# without adding a pod, sidecar, or runtime dependency to Threat Bot.
resource "google_compute_resource_policy" "ti_bot_data_snapshots" {
  project     = var.project_id
  name        = "${var.project_id}-ti-bot-data-daily"
  region      = var.region
  description = "Daily snapshots of the production Threat Bot SQLite Persistent Disk"

  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "04:00"
      }
    }

    retention_policy {
      max_retention_days    = 7
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }

    snapshot_properties {
      guest_flush       = false
      storage_locations = [var.region]
      labels = {
        application = "ti-bot"
        environment = local.environment
        data        = "sqlite"
      }
    }
  }

  # Removing the only automated backup schedule must be an explicit break-glass
  # operation, not a side effect of a broad Terraform destroy.
  deletion_policy = "PREVENT"
}

resource "google_compute_disk_resource_policy_attachment" "ti_bot_data_snapshots" {
  project = var.project_id
  name    = google_compute_resource_policy.ti_bot_data_snapshots.name
  disk    = data.google_compute_disk.ti_bot_data.name
  zone    = var.ti_bot_data_disk_zone

  deletion_policy = "PREVENT"
}
