mock_provider "google" {
  override_during = plan

  mock_resource "google_service_account" {
    defaults = {
      email = "downloads-prod@craftedsignal-test.iam.gserviceaccount.com"
      name  = "projects/craftedsignal-test/serviceAccounts/downloads-prod@craftedsignal-test.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_compute_global_address" {
    defaults = {
      address = "203.0.113.10"
    }
  }
}

variables {
  project_id                      = "craftedsignal-test"
  project_number                  = "123456789012"
  environment                     = "prod"
  image                           = "europe-west1-docker.pkg.dev/craftedsignal-test/downloads/downloads@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  domain                          = "downloads.example.com"
  github_app_id                   = "1000001"
  github_installation_id          = "2000001"
  licenses_github_app_id          = "1000002"
  licenses_github_installation_id = "2000002"
  security_policy_id              = "projects/craftedsignal-test/global/securityPolicies/craftedsignal-waf-prod"
  ssl_policy_id                   = "projects/craftedsignal-test/global/sslPolicies/craftedsignal-modern"
  notification_channels           = ["projects/craftedsignal-test/notificationChannels/1"]
}

run "service_matches_the_download_gate_contract" {
  command = plan

  assert {
    condition = alltrue([
      google_cloud_run_v2_service.downloads[0].name == "downloads-prod",
      google_cloud_run_v2_service.downloads[0].location == "europe-west1",
      google_cloud_run_v2_service.downloads[0].ingress == "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
      google_cloud_run_v2_service.downloads[0].template[0].service_account == "downloads-prod@craftedsignal-test.iam.gserviceaccount.com",
    ])
    error_message = "The gate must run as its own identity and accept load-balancer traffic only."
  }

  assert {
    condition = alltrue([
      google_cloud_run_v2_service.downloads[0].template[0].timeout == "900s",
      google_cloud_run_v2_service.downloads[0].template[0].scaling[0].min_instance_count == 0,
      google_cloud_run_v2_service.downloads[0].template[0].scaling[0].max_instance_count == 2,
      google_compute_backend_service.downloads[0].timeout_sec == 900,
    ])
    error_message = "Downloads need the 900 s request timeout on the service and its backend, scale to zero, and at most two instances."
  }

  assert {
    condition = alltrue([
      google_cloud_run_v2_service.downloads[0].template[0].containers[0].startup_probe[0].http_get[0].path == "/healthz",
      google_cloud_run_v2_service.downloads[0].template[0].containers[0].liveness_probe[0].http_get[0].path == "/healthz",
    ])
    error_message = "Startup and liveness must probe GET /healthz."
  }

  assert {
    condition = toset([
      for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.name
      ]) == toset([
      "GOOGLE_CLOUD_PROJECT", "FIRESTORE_DATABASE", "GITHUB_APP_ID", "GITHUB_INSTALLATION_ID", "GITHUB_REPO",
      "LICENSES_GITHUB_APP_ID", "LICENSES_GITHUB_INSTALLATION_ID", "LICENSES_REPO", "LICENSES_PATH",
      "DAILY_DOWNLOAD_LIMIT", "TRUSTED_PROXIES", "GITHUB_APP_PRIVATE_KEY", "LICENSES_GITHUB_APP_PRIVATE_KEY",
    ])
    error_message = "The gate must receive exactly the settings its configuration reads."
  }

  assert {
    condition = alltrue([
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "GOOGLE_CLOUD_PROJECT"]) == "craftedsignal-test",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "FIRESTORE_DATABASE"]) == "downloads",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "GITHUB_APP_ID"]) == "1000001",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "GITHUB_INSTALLATION_ID"]) == "2000001",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "GITHUB_REPO"]) == "CraftedSignal/releases",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "LICENSES_GITHUB_APP_ID"]) == "1000002",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "LICENSES_GITHUB_INSTALLATION_ID"]) == "2000002",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "LICENSES_REPO"]) == "CraftedSignal/licensing",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "LICENSES_PATH"]) == "active-licenses.json",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "DAILY_DOWNLOAD_LIMIT"]) == "20",
    ])
    error_message = "Plain settings must match the configuration the service reads."
  }

  assert {
    condition     = one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value if setting.name == "TRUSTED_PROXIES"]) == "130.211.0.0/22,35.191.0.0/16,203.0.113.10"
    error_message = "TRUSTED_PROXIES must list Google's front-end ranges and the load balancer's forwarding-rule address, and nothing else."
  }

  assert {
    condition = alltrue([
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value_source[0].secret_key_ref[0].secret if setting.name == "GITHUB_APP_PRIVATE_KEY"]) == google_secret_manager_secret.github_app_private_key.secret_id,
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value_source[0].secret_key_ref[0].version if setting.name == "GITHUB_APP_PRIVATE_KEY"]) == "latest",
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value_source[0].secret_key_ref[0].secret if setting.name == "LICENSES_GITHUB_APP_PRIVATE_KEY"]) == google_secret_manager_secret.licenses_github_app_private_key.secret_id,
      one([for setting in google_cloud_run_v2_service.downloads[0].template[0].containers[0].env : setting.value_source[0].secret_key_ref[0].version if setting.name == "LICENSES_GITHUB_APP_PRIVATE_KEY"]) == "latest",
    ])
    error_message = "Both GitHub App private keys must come from their Secret Manager secrets, never from a plain value."
  }
}

run "runtime_identity_reads_only_its_secrets_and_database" {
  command = plan

  assert {
    condition = alltrue([
      google_secret_manager_secret.github_app_private_key.secret_id == "downloads-github-app-private-key-prod",
      google_secret_manager_secret.licenses_github_app_private_key.secret_id == "downloads-licenses-github-app-private-key-prod",
      google_secret_manager_secret_iam_member.github_app_private_key_access.role == "roles/secretmanager.secretAccessor",
      google_secret_manager_secret_iam_member.github_app_private_key_access.member == "serviceAccount:downloads-prod@craftedsignal-test.iam.gserviceaccount.com",
      google_secret_manager_secret_iam_member.licenses_github_app_private_key_access.role == "roles/secretmanager.secretAccessor",
      google_secret_manager_secret_iam_member.licenses_github_app_private_key_access.member == "serviceAccount:downloads-prod@craftedsignal-test.iam.gserviceaccount.com",
    ])
    error_message = "The runtime identity must hold secretAccessor on exactly its two secrets."
  }

  assert {
    condition = alltrue([
      google_project_iam_member.firestore_user.role == "roles/datastore.user",
      google_project_iam_member.firestore_user.member == "serviceAccount:downloads-prod@craftedsignal-test.iam.gserviceaccount.com",
      google_project_iam_member.firestore_user.condition[0].expression == "resource.name == \"projects/craftedsignal-test/databases/downloads\"",
    ])
    error_message = "Firestore access must be conditioned on the gate's own database, leaving every other database in the project out of reach."
  }

  assert {
    condition = alltrue([
      length(google_secret_manager_secret.github_app_private_key.topics) == 0,
      length(google_secret_manager_secret.github_app_private_key.rotation) == 0,
      length(google_secret_manager_secret.licenses_github_app_private_key.topics) == 0,
      length(google_secret_manager_secret.licenses_github_app_private_key.rotation) == 0,
    ])
    error_message = "Module consumers must opt in before secret rotation is configured."
  }
}

run "firestore_is_protected_and_indexed" {
  command = plan

  assert {
    condition = alltrue([
      google_firestore_database.downloads.name == "downloads",
      google_firestore_database.downloads.type == "FIRESTORE_NATIVE",
      google_firestore_database.downloads.location_id == "europe-west1",
      google_firestore_database.downloads.deletion_policy == "ABANDON",
      google_firestore_database.downloads.delete_protection_state == "DELETE_PROTECTION_ENABLED",
      google_firestore_database.downloads.point_in_time_recovery_enablement == "POINT_IN_TIME_RECOVERY_ENABLED",
    ])
    error_message = "The gate needs its own protected, recoverable Firestore Native database."
  }

  assert {
    condition = alltrue([
      google_firestore_field.sessions_expires_at.database == "downloads",
      google_firestore_field.sessions_expires_at.collection == "sessions",
      google_firestore_field.sessions_expires_at.field == "expires_at",
      length(google_firestore_field.sessions_expires_at.ttl_config) == 1,
    ])
    error_message = "Sessions must expire through a TTL policy on expires_at."
  }

  assert {
    condition = alltrue([
      google_firestore_index.downloads_by_license_started_at.database == "downloads",
      google_firestore_index.downloads_by_license_started_at.collection == "downloads",
      join(",", [for field in google_firestore_index.downloads_by_license_started_at.fields : "${field.field_path}:${field.order}"]) == "license_id:ASCENDING,started_at:ASCENDING",
    ])
    error_message = "The daily-limit count needs the license_id, started_at composite index."
  }
}

run "edge_uses_the_shared_policy_and_tls_policy" {
  command = plan

  assert {
    condition = alltrue([
      google_compute_backend_service.downloads[0].security_policy == "projects/craftedsignal-test/global/securityPolicies/craftedsignal-waf-prod",
      google_compute_backend_service.downloads[0].load_balancing_scheme == "EXTERNAL_MANAGED",
      google_compute_target_https_proxy.downloads[0].ssl_policy == "projects/craftedsignal-test/global/sslPolicies/craftedsignal-modern",
      google_compute_managed_ssl_certificate.downloads[0].managed[0].domains == tolist(["downloads.example.com"]),
      google_compute_global_forwarding_rule.downloads[0].port_range == "443",
    ])
    error_message = "The public gate must sit behind the shared Cloud Armor policy and the shared production TLS policy."
  }

  assert {
    condition     = length(google_cloud_run_v2_service_iam_member.public_invoker) == 0 && length(google_tags_location_tag_binding.downloads_public) == 0
    error_message = "Module consumers must opt in before an allUsers invoker is granted."
  }
}

run "public_invocation_tags_the_service_for_the_org_policy_exception" {
  command = plan

  variables {
    public_invocation       = true
    public_access_tag_value = "tagValues/281470000000000"
  }

  assert {
    condition = alltrue([
      google_cloud_run_v2_service_iam_member.public_invoker[0].role == "roles/run.invoker",
      google_cloud_run_v2_service_iam_member.public_invoker[0].member == "allUsers",
      google_tags_location_tag_binding.downloads_public[0].parent == "//run.googleapis.com/projects/123456789012/locations/europe-west1/services/downloads-prod",
      google_tags_location_tag_binding.downloads_public[0].tag_value == "tagValues/281470000000000",
      google_tags_location_tag_binding.downloads_public[0].location == "europe-west1",
    ])
    error_message = "Opting in must grant the allUsers invoker and bind the public_access tag to this service only."
  }
}

run "secrets_use_the_configured_rotation_channel" {
  command = plan

  variables {
    secret_rotation_topic     = "projects/craftedsignal-prod/topics/secret-rotation-prod"
    secret_rotation_next_time = "2026-12-20T00:00:00Z"
  }

  assert {
    condition = alltrue([
      google_secret_manager_secret.github_app_private_key.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod",
      google_secret_manager_secret.github_app_private_key.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z",
      google_secret_manager_secret.github_app_private_key.rotation[0].rotation_period == "5184000s",
      google_secret_manager_secret.licenses_github_app_private_key.topics[0].name == "projects/craftedsignal-prod/topics/secret-rotation-prod",
      google_secret_manager_secret.licenses_github_app_private_key.rotation[0].next_rotation_time == "2026-12-20T00:00:00Z",
      google_secret_manager_secret.licenses_github_app_private_key.rotation[0].rotation_period == "5184000s",
    ])
    error_message = "Both GitHub App key secrets must use the configured 60-day schedule."
  }
}

run "nothing_is_served_before_an_image_is_pinned" {
  command = plan

  variables {
    image = ""
  }

  assert {
    condition = alltrue([
      length(google_cloud_run_v2_service.downloads) == 0,
      length(google_compute_global_forwarding_rule.downloads) == 0,
      length(google_compute_global_address.downloads) == 0,
      length(google_monitoring_alert_policy.service_5xx) == 0,
      length(google_monitoring_alert_policy.service_error_logs) == 0,
      output.load_balancer_ip == "",
      output.service_url == "",
    ])
    error_message = "With no published image the module must not create a service, a public address or alerts."
  }

  assert {
    condition = alltrue([
      google_firestore_database.downloads.name == "downloads",
      google_secret_manager_secret.github_app_private_key.secret_id == "downloads-github-app-private-key-prod",
      google_secret_manager_secret.licenses_github_app_private_key.secret_id == "downloads-licenses-github-app-private-key-prod",
    ])
    error_message = "The database and the secret containers must exist before the first image, so their values can be set first."
  }
}
