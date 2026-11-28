# gcp-infrastructure/terraform/modules/security/kms.tf

# KMS keyring for the environment
resource "google_kms_key_ring" "main" {
  name     = "craftedsignal-${var.environment}"
  location = var.region
  project  = var.project_id

  depends_on = [google_project_service.required_apis["cloudkms.googleapis.com"]]
}

# Symmetric keys rotate yearly. Every rotation adds an HSM key version that is
# billed until it is destroyed, and most old versions still protect data: GKE
# keeps old Secrets on theirs, Cloud SQL needs the instance's original version,
# and backups, audit-log objects and tenant keys stay on the version that was
# primary when they were written. Key material never leaves the HSM, so a
# shorter period adds cost without reducing exposure.
locals {
  kms_rotation_period = "31536000s" # 365 days
}

# Key for Cloud SQL encryption
resource "google_kms_crypto_key" "cloudsql" {
  name            = "cloudsql-key"
  key_ring        = google_kms_key_ring.main.id
  rotation_period = local.kms_rotation_period
  purpose         = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Key for GKE secrets encryption
resource "google_kms_crypto_key" "gke_secrets" {
  name            = "gke-secrets-key"
  key_ring        = google_kms_key_ring.main.id
  rotation_period = local.kms_rotation_period
  purpose         = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Key for GCS bucket encryption
resource "google_kms_crypto_key" "storage" {
  name            = "storage-key"
  key_ring        = google_kms_key_ring.main.id
  rotation_period = local.kms_rotation_period
  purpose         = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Asymmetric signing key for Binary Authorization attestor
resource "google_kms_crypto_key" "attestor" {
  name     = "binauthz-attestor-key"
  key_ring = google_kms_key_ring.main.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key" "platform_kek" {
  name            = var.application_encryption.platform_kek_name
  key_ring        = google_kms_key_ring.main.id
  rotation_period = local.kms_rotation_period
  purpose         = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Grant Cloud SQL service account access to KMS key
resource "google_kms_crypto_key_iam_member" "cloudsql_encrypt" {
  crypto_key_id = google_kms_crypto_key.cloudsql.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${var.project_number}@gcp-sa-cloud-sql.iam.gserviceaccount.com"
}

# Grant GKE service account access to KMS key
resource "google_kms_crypto_key_iam_member" "gke_encrypt" {
  crypto_key_id = google_kms_crypto_key.gke_secrets.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${var.project_number}@container-engine-robot.iam.gserviceaccount.com"
}

# Grant GCS service account access to KMS key
resource "google_kms_crypto_key_iam_member" "storage_encrypt" {
  crypto_key_id = google_kms_crypto_key.storage.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${var.project_number}@gs-project-accounts.iam.gserviceaccount.com"
}

# Grant Secret Manager service agent access to storage KMS key (for CMEK-encrypted secrets)
resource "google_kms_crypto_key_iam_member" "secretmanager_encrypt" {
  crypto_key_id = google_kms_crypto_key.storage.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${var.project_number}@gcp-sa-secretmanager.iam.gserviceaccount.com"
}

resource "google_kms_crypto_key_iam_member" "platform_runtime_encrypt" {
  for_each = local.application_encryption_runtime_services

  crypto_key_id = google_kms_crypto_key.platform_kek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${local.runtime_service_account_emails[each.key]}"
}

resource "google_kms_crypto_key_iam_member" "platform_key_broker_decrypt" {
  crypto_key_id = google_kms_crypto_key.platform_kek.id
  role          = var.application_encryption.key_broker_kms_role
  member        = "serviceAccount:${local.key_broker_service_account_email}"
}
