mock_provider "google" { override_during = plan }
mock_provider "random" { override_during = plan }
mock_provider "kubernetes" { override_during = plan }
mock_provider "kubernetes" {
  alias           = "runtime_security"
  override_during = plan
}

run "enabling_requires_all_numeric_github_app_ids" {
  command = plan
  variables { enable_downloads = true }
  plan_options { target = [module.downloads] }
  expect_failures = [
    var.downloads_github_app_id,
    var.downloads_github_installation_id,
    var.downloads_licenses_github_app_id,
    var.downloads_licenses_github_installation_id,
  ]
}
mock_provider "helm" { override_during = plan }
mock_provider "helm" {
  alias           = "application"
  override_during = plan
}
mock_provider "cloudflare" { override_during = plan }
mock_provider "time" { override_during = plan }

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "test-token"
}

run "disabled_by_default_needs_no_app_ids_or_downloads_resources" {
  command = plan
  plan_options { target = [module.downloads, cloudflare_dns_record.downloads] }
  assert {
    condition = (
      !var.enable_downloads &&
      length(module.downloads) == 0 &&
      length(cloudflare_dns_record.downloads) == 0
    )
    error_message = "Production must plan without download app IDs or creating download-gate resources until explicitly enabled."
  }
}

run "configured_downloads_keeps_service_private_until_image_is_pinned" {
  command = plan
  variables {
    enable_downloads                          = true
    downloads_github_app_id                   = "1001"
    downloads_github_installation_id          = "2001"
    downloads_licenses_github_app_id          = "1002"
    downloads_licenses_github_installation_id = "2002"
    downloads_container_image                 = ""
  }
  plan_options { target = [module.downloads, cloudflare_dns_record.downloads] }
  assert {
    condition = (
      length(module.downloads) == 1 &&
      module.downloads[0].service_url == "" &&
      module.downloads[0].load_balancer_ip == "" &&
      length(cloudflare_dns_record.downloads) == 0
    )
    error_message = "Configured downloads must not expose a service or DNS record before its first reviewed image."
  }
}
