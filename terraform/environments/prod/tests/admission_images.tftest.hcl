# Keep Google's real schema: Terraform mocks do not support ephemeral types.
# Resource overrides below prevent cloud calls in this offline plan.
mock_provider "random" { override_during = plan }
mock_provider "kubernetes" { override_during = plan }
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
  cloudflare_api_token    = "unused-test-token"
  authorized_networks     = []
}

# Mock providers cannot implement ephemeral resources. These offline tests do
# not need credentials or secret reads; replace the whole inputs module.
override_module {
  target = module.ephemeral_inputs
  outputs = {
    google_access_token           = "test-token"
    slack_webhook_token           = "test-token"
    error_reporting_slack_webhook = "test-token"
  }
}

override_resource {
  target = module.security.google_binary_authorization_policy.policy
}

run "blocking_admission_covers_maintenance_and_vendor_images" {
  command = plan
  plan_options {
    target = [module.security.google_binary_authorization_policy.policy]
  }
  assert {
    condition     = var.binary_authorization_enforcement_mode == "ENFORCED_BLOCK_AND_AUDIT_LOG"
    error_message = "The production default must block unattested images."
  }
  assert {
    condition = (
      length(local.approved_vendor_images) == 5 &&
      alltrue([for image in local.approved_vendor_images : can(regex("^[a-z0-9.-]+/[A-Za-z0-9._/-]+@sha256:[a-f0-9]{64}$", image))]) &&
      length([for image in local.approved_vendor_images : image if startswith(image, "docker.io/library/postgres@sha256:")]) == 1 &&
      length([for image in local.approved_vendor_images : image if startswith(image, "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:")]) == 2 &&
      contains(local.approved_vendor_images, "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:e0cbea7b63455c1635d354ef456696d019dd02a5db47bf1994e849823e71ae89")
    )
    error_message = "Maintenance, official Temporal tools and rollback images need exact immutable approvals; mutable images and registry wildcards are forbidden."
  }

  assert {
    condition = alltrue([
      for image in concat([
        for image in [
          local.temporal_admission_values.server.image,
          local.temporal_admission_values.admintools.image,
        ] : "docker.io/${trimprefix(image.repository, "docker.io/")}@${split("@", image.tag)[1]}"
        if contains(["temporalio/server", "temporalio/admin-tools"], trimprefix(image.repository, "docker.io/"))
        ], [
        for container in yamldecode(file("${path.module}/../../../k8s/base/vacuum-analyze-job.yaml")).spec.template.spec.containers : container.image
      ]) : contains(local.approved_vendor_images, replace(image, "/:[^/:@]+(@sha256:[a-f0-9]{64})$/", "$1"))
    ])
    error_message = "Official Temporal and maintenance image references must exactly match their digest-only approvals."
  }

  assert {
    condition = (
      local.temporal_admission_values.server.image.repository == "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/temporal-server" &&
      !anytrue([for image in local.approved_vendor_images : strcontains(image, "docker.pkg.dev/")]) &&
      contains(local.approved_vendor_images, "docker.io/temporalio/server@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670") &&
      var.binary_authorization_enforcement_mode == "ENFORCED_BLOCK_AND_AUDIT_LOG"
    )
    error_message = "The private Temporal server must require first-party attestation, with the exact official server retained only for rollback."
  }
}
