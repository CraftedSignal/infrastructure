mock_provider "google" {
  override_during = plan

  override_resource {
    target = google_service_account.gke_node
    values = {
      email = "gke-node-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_service_account.app
    values = {
      email = "craftedsignal-app@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/craftedsignal-app@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_service_account.worker
    values = {
      email = "craftedsignal-worker@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/craftedsignal-worker@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_service_account.terraform
    values = {
      email = "sa-terraform-prod@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/sa-terraform-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_service_account.deploy
    values = {
      name = "projects/craftedsignal-test/serviceAccounts/sa-deploy-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  override_resource {
    target = google_service_account.app_deploy
    values = {
      email = "sa-app-deploy-prod@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/sa-app-deploy-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }
}

run "downloads_permissions_are_granted_only_when_enabled" {
  command = plan
  variables { enable_downloads = false }
  assert {
    condition = alltrue([
      for permission in ["datastore.indexes.create", "datastore.indexes.delete", "datastore.indexes.get", "datastore.indexes.list", "datastore.indexes.update", "datastore.operations.get"] :
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, permission)
    ])
    error_message = "The Terraform identity must not gain download-gate index permissions while downloads is disabled."
  }
}

run "downloads_permissions_enabled" {
  command = plan
  variables { enable_downloads = true }
  assert {
    condition = alltrue([
      for permission in ["datastore.indexes.create", "datastore.indexes.delete", "datastore.indexes.get", "datastore.indexes.list", "datastore.indexes.update", "datastore.operations.get"] :
      contains(google_project_iam_custom_role.terraform_provisioner.permissions, permission)
    ])
    error_message = "The enabled download gate must be provisionable with its reviewed index permissions."
  }
}

variables {
  project_id                     = "craftedsignal-test"
  project_number                 = "123456789012"
  region                         = "europe-west1"
  environment                    = "prod"
  workload_identity_pool_name    = "projects/123456789012/locations/global/workloadIdentityPools/github-actions"
  allowed_policy_member_domains  = ["C0123456789"]
  enable_access_approval         = true
  access_approval_approver_email = "operator@reserved.example"
  terraform_secret_payload_secret_ids = [
    "craftedsignal-license-key",
    "slack-webhook-token",
  ]
}

run "security_defaults" {
  command = plan

  assert {
    condition = alltrue([
      google_kms_crypto_key.cloudsql.version_template[0].protection_level == "HSM",
      google_kms_crypto_key.gke_secrets.version_template[0].protection_level == "HSM",
      google_kms_crypto_key.storage.version_template[0].protection_level == "HSM",
      google_kms_crypto_key.attestor.version_template[0].protection_level == "HSM",
      google_kms_crypto_key.platform_kek.version_template[0].protection_level == "HSM",
    ])
    error_message = "Security KMS keys must stay HSM-backed."
  }

  assert {
    condition = alltrue([
      google_kms_crypto_key.platform_kek.name == "platform-kek",
      google_kms_crypto_key.platform_kek.purpose == "ENCRYPT_DECRYPT",
    ])
    error_message = "The application encryption platform KEK must exist and support envelope encryption."
  }

  assert {
    condition     = google_binary_authorization_policy.policy.default_admission_rule[0].enforcement_mode == "DRYRUN_AUDIT_LOG_ONLY"
    error_message = "Live environments must default Binary Authorization to dry-run until enforcement is explicitly enabled."
  }

  assert {
    condition     = length(google_kms_crypto_key_iam_member.platform_runtime_encrypt) == 0
    error_message = "Runtime service accounts must not get direct platform KEK access unless explicitly enabled."
  }

  assert {
    condition     = google_kms_crypto_key_iam_member.platform_key_broker_decrypt.role == "roles/cloudkms.cryptoKeyEncrypterDecrypter"
    error_message = "The key broker must be able to wrap and unwrap tenant DEKs by default."
  }

  assert {
    condition     = length(google_kms_crypto_key_iam_member.attestation_signers) == 3
    error_message = "The Threat Bot deploy, app deploy, and Terraform service accounts must be able to sign manual GitHub Actions deploy attestations."
  }

  assert {
    condition     = length(google_project_iam_member.attestation_occurrence_writers) == 3
    error_message = "The Threat Bot deploy, app deploy, and Terraform service accounts must be able to create attestation occurrences."
  }

  assert {
    condition     = !contains(keys(google_project_iam_member.terraform), "roles/containeranalysis.occurrences.editor")
    error_message = "The Terraform attestation occurrence grant must be managed by exactly one resource."
  }

  assert {
    condition = alltrue([
      google_compute_project_metadata_item.enable_os_login.value == "TRUE",
      google_compute_project_metadata_item.enable_os_login_2fa.value == "TRUE",
    ])
    error_message = "OS Login and OS Login 2FA must be enabled in project metadata."
  }

  assert {
    condition = alltrue([
      google_project_access_approval_settings.production[0].project_id == "craftedsignal-test",
      google_project_access_approval_settings.production[0].deletion_policy == "PREVENT",
      tolist(google_project_access_approval_settings.production[0].enrolled_services)[0].cloud_product == "all",
      tolist(google_project_access_approval_settings.production[0].enrolled_services)[0].enrollment_level == "BLOCK_ALL",
      contains(
        google_project_access_approval_settings.production[0].notification_emails,
        "operator@reserved.example",
      ),
    ])
    error_message = "Production Access Approval must block all supported products and notify the approved operator."
  }

  assert {
    condition = alltrue([
      google_project_iam_member.access_approval_approver[0].role == "roles/accessapproval.approver",
      google_project_iam_member.access_approval_approver[0].member == "user:operator@reserved.example",
      google_project_iam_member.terraform_access_approval_config[0].role == "roles/accessapproval.configEditor",
    ])
    error_message = "Access Approval must have a human approver and remain maintainable by Terraform."
  }

  assert {
    condition = alltrue([
      for binding in google_project_iam_member.terraform :
      !strcontains(lower(binding.role), "admin") &&
      !contains(["roles/editor", "roles/owner"], lower(binding.role))
    ])
    error_message = "The Terraform service account must not use project-level admin, Editor, or Owner roles."
  }

  assert {
    condition = alltrue([
      google_project_iam_member.terraform_provisioner.role == "projects/craftedsignal-test/roles/craftedsignalTerraformProd",
      google_project_iam_member.terraform_kubernetes_developer.role == "roles/container.developer",
      google_project_iam_member.terraform_kubernetes_developer.member == "serviceAccount:sa-terraform-prod@craftedsignal-test.iam.gserviceaccount.com",
      !contains(keys(google_project_iam_member.terraform), "roles/orgpolicy.policyAdmin"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "orgpolicy.policies.update"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "secretmanager.versions.access"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "storage.objects.get"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "storage.objects.list"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "cloudkms.cryptoKeyVersions.useToDecrypt"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "cloudkms.cryptoKeyVersions.useToEncrypt"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "resourcemanager.projects.list"),
    ])
    error_message = "The custom Terraform role must be bound without secret payload, Storage object, or KMS cryptographic access."
  }

  assert {
    condition = toset(google_project_iam_custom_role.deploy.permissions) == toset([
      "container.clusters.connect",
      "container.clusters.get",
    ])
    error_message = "The TI deploy identity must use namespace RBAC and have only GKE discovery/connect IAM permissions."
  }

  assert {
    condition = alltrue([
      google_service_account.app_deploy.account_id == "sa-app-deploy-prod",
      toset(google_project_iam_custom_role.app_deploy.permissions) == toset([
        "container.clusters.connect",
        "container.clusters.get",
      ]),
      google_project_iam_member.app_deploy_container.member == "serviceAccount:sa-app-deploy-prod@craftedsignal-test.iam.gserviceaccount.com",
      google_service_account_iam_member.app_deploy_environment_workload_identity.member == "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-app.yml@refs/heads/main",
    ])
    error_message = "The app deploy identity must authenticate keylessly and have only GKE cluster discovery/connect IAM permissions."
  }

  assert {
    condition = alltrue([
      length(google_secret_manager_secret_iam_member.terraform_secret_payload_access) == 2,
      toset(keys(google_secret_manager_secret_iam_member.terraform_secret_payload_access)) == toset([
        "craftedsignal-license-key",
        "slack-webhook-token",
      ]),
      alltrue([
        for binding in google_secret_manager_secret_iam_member.terraform_secret_payload_access :
        binding.role == "roles/secretmanager.secretAccessor" &&
        binding.member == "serviceAccount:sa-terraform-prod@craftedsignal-test.iam.gserviceaccount.com"
      ]),
    ])
    error_message = "Terraform secret payload access must stay resource-scoped to the explicitly declared secret IDs."
  }

  assert {
    condition = alltrue([
      for permission in [
        "cloudscheduler.jobs.get",
        "compute.instanceGroupManagers.list",
        "containeranalysis.notes.getIamPolicy",
        "datastore.databases.get",
        "datastore.databases.getMetadata",
        "pubsub.subscriptions.get",
        "pubsub.topics.get",
        "run.jobs.get",
        "run.operations.get",
        "run.services.get",
      ] : contains(google_project_iam_custom_role.terraform_provisioner.permissions, permission)
    ])
    error_message = "The Terraform provisioner must be able to refresh every managed scheduler, attestor, Firestore, Pub/Sub, and Cloud Run resource."
  }

  assert {
    condition = alltrue([
      contains(google_project_iam_custom_role.terraform_provisioner.permissions, "serviceusage.services.enable"),
      contains(google_project_iam_custom_role.terraform_provisioner.permissions, "serviceusage.services.get"),
      contains(google_project_iam_custom_role.terraform_provisioner.permissions, "serviceusage.services.use"),
      !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "serviceusage.services.disable"),
    ])
    error_message = "Terraform must enable and inspect APIs without being able to disable security logging or monitoring APIs."
  }

  assert {
    condition = toset(keys(google_project_iam_member.gke_node)) == toset([
      "roles/container.defaultNodeServiceAccount",
      "roles/logging.logWriter",
      "roles/monitoring.metricWriter",
      "roles/monitoring.viewer",
      "roles/stackdriver.resourceMetadata.writer",
      "roles/artifactregistry.reader",
      "roles/autoscaling.metricsWriter",
    ])
    error_message = "The future GKE node service account must have exactly the seven approved node roles."
  }

  assert {
    condition = alltrue([
      for binding in google_project_iam_member.gke_node :
      binding.member == "serviceAccount:${google_service_account.gke_node.email}"
    ])
    error_message = "Every GKE node role must target the dedicated future node service account."
  }

  assert {
    condition = alltrue([
      google_service_account_iam_member.app_self_token_creator.service_account_id == google_service_account.app.name,
      google_service_account_iam_member.app_self_token_creator.role == "roles/iam.serviceAccountTokenCreator",
      google_service_account_iam_member.app_self_token_creator.member == "serviceAccount:${google_service_account.app.email}",
      google_service_account_iam_member.worker_self_token_creator.service_account_id == google_service_account.worker.name,
      google_service_account_iam_member.worker_self_token_creator.role == "roles/iam.serviceAccountTokenCreator",
      google_service_account_iam_member.worker_self_token_creator.member == "serviceAccount:${google_service_account.worker.email}",
    ])
    error_message = "App and worker identities must retain service-account-scoped Token Creator grants for keyless Gmail delegation."
  }
}

run "enforced_binary_authorization" {
  command = plan

  variables {
    binary_authorization_enforcement_mode = "ENFORCED_BLOCK_AND_AUDIT_LOG"
  }

  assert {
    condition     = google_binary_authorization_policy.policy.default_admission_rule[0].enforcement_mode == "ENFORCED_BLOCK_AND_AUDIT_LOG"
    error_message = "Binary Authorization enforcement must be configurable once manual deploy attestations are active."
  }
}

run "confidential_space_attestation" {
  command = plan

  variables {
    application_encryption = {
      create_key_broker_service_account = false
      key_broker_service_account_email  = "cs-key-broker@craftedsignal-test.iam.gserviceaccount.com"
      confidential_space_attestation = {
        enabled = true
        allowed_image_digests = [
          "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ]
      }
    }
  }

  assert {
    condition     = google_iam_workload_identity_pool.confidential_space[0].workload_identity_pool_id == "craftedsignal-prod-attest"
    error_message = "Confidential Space attestation must create the expected workload identity pool."
  }

  assert {
    condition     = strcontains(local.confidential_space_attestation_condition, "cs-key-broker@craftedsignal-test.iam.gserviceaccount.com")
    error_message = "Confidential Space attestation must restrict access to the configured key broker service account."
  }

  assert {
    condition     = strcontains(local.confidential_space_attestation_condition, "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    error_message = "Confidential Space attestation must restrict configured image digests."
  }
}


run "signed_main_workflows_have_disjoint_infrastructure_trust" {
  command = plan

  assert {
    condition = alltrue([
      google_service_account_iam_member.terraform_workload_identity.member == "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-infra.yml@refs/heads/main",
      google_service_account_iam_member.threat_bot_deploy_workload_identity.service_account_id == google_service_account.deploy.name,
      google_service_account_iam_member.threat_bot_deploy_workload_identity.role == "roles/iam.workloadIdentityUser",
      google_service_account_iam_member.threat_bot_deploy_workload_identity.member == "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/deploy-threat-bot.yml@refs/heads/main",
    ])
    error_message = "Terraform administration must admit only deploy-infra; bot namespace deploys must admit only deploy-threat-bot."
  }
}

run "feed_resource_management_excludes_runtime_data_and_impersonation" {
  command = plan
  variables { terraform_feed_resources_enabled = true }
  assert {
    condition     = alltrue([for permission in ["certificatemanager.certs.get", "certificatemanager.certs.create", "certificatemanager.certmapentries.get", "certificatemanager.certmaps.use", "artifactregistry.repositories.get", "artifactregistry.repositories.setIamPolicy", "iam.googleapis.com/workloadIdentityPools.get", "iam.googleapis.com/workloadIdentityPools.getAttestationRules", "iam.googleapis.com/workloadIdentityPoolProviders.update"] : contains(google_project_iam_custom_role.terraform_provisioner.permissions, permission)])
    error_message = "Feed infrastructure must remain manageable by the protected Terraform identity."
  }
  assert {
    condition     = alltrue([for permission in ["artifactregistry.repositories.downloadArtifacts", "artifactregistry.repositories.uploadArtifacts", "storage.objects.get", "storage.objects.create", "iam.serviceAccounts.getAccessToken", "cloudkms.cryptoKeyVersions.useToSign"] : !contains(google_project_iam_custom_role.terraform_provisioner.permissions, permission)])
    error_message = "Infrastructure management must not grant runtime data, image content, token creation, or signing privileges."
  }
}

run "feed_attestation_metadata_read_is_opt_in" {
  command = plan
  variables { terraform_feed_resources_enabled = false }
  assert {
    condition     = !contains(google_project_iam_custom_role.terraform_provisioner.permissions, "iam.googleapis.com/workloadIdentityPools.getAttestationRules")
    error_message = "Attestation metadata read must not be added outside the existing feed resource management gate."
  }
}
