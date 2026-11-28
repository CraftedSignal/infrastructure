# gcp-infrastructure/terraform/modules/security/binary_authorization.tf

# Container Analysis note (required by attestor)
resource "google_container_analysis_note" "attestor" {
  name    = "craftedsignal-${var.environment}-attestor-note"
  project = var.project_id

  attestation_authority {
    hint {
      human_readable_name = "CraftedSignal ${var.environment} build attestor"
    }
  }

  depends_on = [google_project_service.required_apis["containeranalysis.googleapis.com"]]
}

# Binary Authorization attestor
resource "google_binary_authorization_attestor" "build" {
  name    = "craftedsignal-${var.environment}-build"
  project = var.project_id

  attestation_authority_note {
    note_reference = google_container_analysis_note.attestor.name

    public_keys {
      id = data.google_kms_crypto_key_version.attestor_public_key.id
      pkix_public_key {
        public_key_pem      = data.google_kms_crypto_key_version.attestor_public_key.public_key[0].pem
        signature_algorithm = data.google_kms_crypto_key_version.attestor_public_key.public_key[0].algorithm
      }
    }
  }

  depends_on = [google_project_service.required_apis["binaryauthorization.googleapis.com"]]
}

data "google_kms_crypto_key_version" "attestor_public_key" {
  crypto_key = google_kms_crypto_key.attestor.id
  version    = 2
}

# Binary Authorization policy
resource "google_binary_authorization_policy" "policy" {
  project                       = var.project_id
  global_policy_evaluation_mode = "ENABLE"

  # Default: require attestation
  default_admission_rule {
    evaluation_mode  = "REQUIRE_ATTESTATION"
    enforcement_mode = var.binary_authorization_enforcement_mode

    require_attestations_by = [
      google_binary_authorization_attestor.build.name,
    ]
  }

  dynamic "admission_whitelist_patterns" {
    for_each = var.binary_authorization_approved_images
    content {
      name_pattern = admission_whitelist_patterns.value
    }
  }

  # Exempt GKE system images and Google-managed containers
  admission_whitelist_patterns {
    name_pattern = "gke.gcr.io/*"
  }
  admission_whitelist_patterns {
    name_pattern = "gcr.io/gke-release/*"
  }
  admission_whitelist_patterns {
    name_pattern = "gcr.io/config-management-release/*"
  }
  admission_whitelist_patterns {
    name_pattern = "gcr.io/cloud-provider-vsphere/*"
  }
  admission_whitelist_patterns {
    name_pattern = "gcr.io/gkeconnect/*"
  }
  admission_whitelist_patterns {
    name_pattern = "gcr.io/gke-multi-cloud-release/*"
  }
  admission_whitelist_patterns {
    name_pattern = "gcr.io/kubebuilder/*"
  }
  admission_whitelist_patterns {
    name_pattern = "${var.region}-docker.pkg.dev/gke-release/*"
  }

  depends_on = [google_project_service.required_apis["binaryauthorization.googleapis.com"]]
}

locals {
  binary_authorization_attestation_writer_service_accounts = {
    app_deploy = google_service_account.app_deploy.email
    deploy     = google_service_account.deploy.email
    terraform  = google_service_account.terraform.email
  }
}

# Grant GitHub Actions deployment identities permission to sign attestations via KMS.
resource "google_kms_crypto_key_iam_member" "attestation_signers" {
  for_each = local.binary_authorization_attestation_writer_service_accounts

  crypto_key_id = google_kms_crypto_key.attestor.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${each.value}"
}

# Grant GitHub Actions deployment identities permission to attach attestation occurrences to the trusted note.
resource "google_container_analysis_note_iam_member" "attestation_note_attachers" {
  for_each = local.binary_authorization_attestation_writer_service_accounts

  note    = google_container_analysis_note.attestor.name
  project = var.project_id
  role    = "roles/containeranalysis.notes.attacher"
  member  = "serviceAccount:${each.value}"
}

resource "google_project_iam_member" "attestation_occurrence_writers" {
  for_each = local.binary_authorization_attestation_writer_service_accounts

  project = var.project_id
  role    = "roles/containeranalysis.occurrences.editor"
  member  = "serviceAccount:${each.value}"
}
