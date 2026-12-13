variables {
  human_operator_email        = "operator@reserved.example"
  billing_administrator_email = "billing-admin@reserved.example"
  billing_alert_email         = "billing-alerts@reserved.example"
}

mock_provider "google" {
  override_during = plan
  override_resource {
    target = google_project_iam_custom_role.prod_state_objects
    values = { id = "projects/craftedsignal-shared-test/roles/terraformProdStateObjects" }
  }
  override_resource {
    target = google_project_iam_custom_role.state_listing
    values = { id = "projects/craftedsignal-shared-test/roles/terraformStateList" }
  }
  override_resource {
    target = google_project_iam_custom_role.terraform_service_usage
    values = { id = "projects/craftedsignal-shared-test/roles/terraformServiceUsageEnableOnly" }
  }
  override_resource {
    target = google_service_account.terraform
    values = {
      email = "sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-shared-test/serviceAccounts/sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com"
    }
  }
}

run "legacy_production_access_remains_until_state_migration" {
  command = plan

  variables {
    operator_access_cidrs                         = ["198.51.100.10/32"]
    project_id                                    = "craftedsignal-shared-test"
    prod_project_id                               = "craftedsignal-prod-test"
    org_id                                        = "123456789012"
    billing_account                               = "000000-000000-000000"
    state_bucket_audit_prepared                   = true
    state_audit_organization_sink_verified        = true
    state_audit_organization_sink_writer_identity = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
  }

  plan_options {
    target = [
      google_project_iam_member.terraform,
      google_project_iam_member.terraform_service_usage,
      google_project_iam_custom_role.terraform_service_usage,
      google_storage_bucket_iam_binding.state_legacy_access,
      google_storage_bucket_iam_member.prod_terraform_state,
      google_storage_bucket_iam_member.prod_terraform_state_listing,
      google_storage_bucket_iam_member.shared_state_bucket_admin,
    ]
  }

  assert {
    condition = alltrue([
      length(google_project_iam_member.terraform) == 3,
      contains(keys(google_project_iam_member.terraform), "roles/storage.admin"),
      !contains(keys(google_project_iam_member.terraform), "roles/serviceusage.serviceUsageAdmin"),
      google_project_iam_member.terraform_service_usage.role == google_project_iam_custom_role.terraform_service_usage.id,
      google_project_iam_member.terraform_service_usage.member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
      contains(google_project_iam_custom_role.terraform_service_usage.permissions, "serviceusage.services.enable"),
      contains(google_project_iam_custom_role.terraform_service_usage.permissions, "serviceusage.services.get"),
      contains(google_project_iam_custom_role.terraform_service_usage.permissions, "serviceusage.services.use"),
      !contains(google_project_iam_custom_role.terraform_service_usage.permissions, "serviceusage.services.disable"),
      length(google_storage_bucket_iam_binding.state_legacy_access) == 4,
      toset(google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyBucketOwner"].members) == toset(["projectOwner:craftedsignal-shared-test"]),
      length(google_project_iam_custom_role.prod_state_objects) == 1,
      length(google_project_iam_custom_role.state_listing) == 1,
      length(google_storage_bucket_iam_member.prod_terraform_state) == 1,
      length(google_storage_bucket_iam_member.prod_terraform_state_listing) == 1,
    ])
    error_message = "The old backend must remain available during migration, while API activation must never grant the shared runner service-disable access."
  }

  assert {
    condition = alltrue([
      google_storage_bucket_iam_member.prod_terraform_state[0].bucket == "craftedsignal-tfstate",
      google_storage_bucket_iam_member.prod_terraform_state[0].role == google_project_iam_custom_role.prod_state_objects[0].id,
      google_storage_bucket_iam_member.prod_terraform_state[0].member == "serviceAccount:sa-terraform-prod@craftedsignal-prod-test.iam.gserviceaccount.com",
      google_storage_bucket_iam_member.prod_terraform_state[0].condition[0].expression == "resource.name.startsWith('projects/_/buckets/craftedsignal-tfstate/objects/prod/')",
      toset(google_project_iam_custom_role.prod_state_objects[0].permissions) == toset([
        "storage.objects.get", "storage.objects.create", "storage.objects.update", "storage.objects.delete",
      ]),
      google_storage_bucket_iam_member.prod_terraform_state_listing[0].role == google_project_iam_custom_role.state_listing[0].id,
      toset(google_project_iam_custom_role.state_listing[0].permissions) == toset(["storage.objects.list"]),
      google_storage_bucket_iam_member.shared_state_bucket_admin[0].bucket == "craftedsignal-tfstate-shared-671785339580",
      google_storage_bucket_iam_member.shared_state_bucket_admin[0].role == "roles/storage.admin",
      google_storage_bucket_iam_member.shared_state_bucket_admin[0].member == "serviceAccount:sa-terraform-shared@craftedsignal-shared-test.iam.gserviceaccount.com",
    ])
    error_message = "Production retains its legacy prefix grant only during migration, and shared storage admin is bucket-scoped to the new shared backend."
  }
}

run "migrated_backends_remove_legacy_production_grants_before_project_admin" {
  command = plan
  variables {
    operator_access_cidrs                         = ["198.51.100.10/32"]
    project_id                                    = "craftedsignal-shared-test"
    prod_project_id                               = "craftedsignal-prod-test"
    org_id                                        = "123456789012"
    billing_account                               = "000000-000000-000000"
    state_backends_migrated                       = true
    shared_state_backend_migrated                 = true
    state_bucket_audit_prepared                   = true
    state_audit_organization_sink_verified        = true
    state_audit_organization_sink_writer_identity = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
    remove_shared_project_storage_admin           = false
  }

  plan_options {
    target = [
      google_project_iam_member.terraform,
      google_storage_bucket_iam_binding.state_legacy_access,
      google_project_iam_custom_role.prod_state_objects,
      google_project_iam_custom_role.state_listing,
      google_storage_bucket_iam_member.prod_terraform_state,
      google_storage_bucket_iam_member.prod_terraform_state_listing,
      google_storage_bucket_iam_member.shared_state_bucket_admin,
    ]
  }

  assert {
    condition = alltrue([
      var.state_backends_migrated,
      var.shared_state_backend_migrated,
      contains(keys(google_project_iam_member.terraform), "roles/storage.admin"),
      google_storage_bucket_iam_member.shared_state_bucket_admin[0].bucket == "craftedsignal-tfstate-shared-671785339580",
    ])
    error_message = "Both migration markers must be active before the production grant cleanup stage."
  }
}

run "final_stage_removes_project_wide_storage_admin" {
  command = plan
  variables {
    operator_access_cidrs                         = ["198.51.100.10/32"]
    project_id                                    = "craftedsignal-shared-test"
    prod_project_id                               = "craftedsignal-prod-test"
    org_id                                        = "123456789012"
    billing_account                               = "000000-000000-000000"
    state_backends_migrated                       = true
    shared_state_backend_migrated                 = true
    state_bucket_audit_prepared                   = true
    state_audit_organization_sink_verified        = true
    state_audit_organization_sink_writer_identity = "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com"
    remove_shared_project_storage_admin           = true
  }

  plan_options {
    target = [google_project_iam_member.terraform, google_storage_bucket_iam_member.shared_state_bucket_admin]
  }

  assert {
    condition = alltrue([
      !contains(keys(google_project_iam_member.terraform), "roles/storage.admin"),
      google_storage_bucket_iam_member.shared_state_bucket_admin[0].role == "roles/storage.admin",
    ])
    error_message = "After both roots migrate, the shared identity must retain only bucket-scoped shared state administration."
  }
}

# Model an already-authenticated native channel; credentials stay outside CI.
override_data {
  target = data.google_monitoring_notification_channel.shared_alerts
  values = { enabled = true }
}
