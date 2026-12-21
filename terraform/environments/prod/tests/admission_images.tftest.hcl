mock_provider "google" { override_during = plan }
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
      length(local.approved_vendor_images) == 7 &&
      alltrue([for image in local.approved_vendor_images : can(regex("^[a-z0-9.-]+/[A-Za-z0-9._/-]+@sha256:[a-f0-9]{64}$", image))]) &&
      length([for image in local.approved_vendor_images : image if startswith(image, "docker.io/library/postgres@sha256:")]) == 2 &&
      contains(local.approved_vendor_images, "docker.io/library/postgres@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42") &&
      length([for image in local.approved_vendor_images : image if startswith(image, "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:")]) == 3 &&
      contains(local.approved_vendor_images, "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:6724206fa45cbbec64ac729745d1e30c6ab4fd881c273afa869aece35f11b239") &&
      contains(local.approved_vendor_images, "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:e2f76afa419dafa07229fdfe7dfaf5814f68c6e4b82658669ef187d90c9c55d0") &&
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
