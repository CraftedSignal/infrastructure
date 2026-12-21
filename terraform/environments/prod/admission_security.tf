# A reviewed commit changing a vendor digest is its approval boundary. Derive
# exemptions from the same chart inputs used by the deployment, so releases
# cannot silently diverge from admission. First-party images need attestations.
locals {
  temporal_admission_values = yamldecode(file("${path.module}/../../../k8s/temporal/values-base.yaml"))
  # Dependabot keeps version tags beside their immutable digests. The Binary
  # Authorization allowlist uses canonical digest-only references.
  vendor_workload_image_references = concat([
    for image in [
      local.temporal_admission_values.server.image,
      local.temporal_admission_values.admintools.image,
    ] : "docker.io/${trimprefix(image.repository, "docker.io/")}@${split("@", image.tag)[1]}"
    if contains(["temporalio/server", "temporalio/admin-tools"], trimprefix(image.repository, "docker.io/"))
    ], [
    for container in yamldecode(file("${path.module}/../../../k8s/base/vacuum-analyze-job.yaml")).spec.template.spec.containers : container.image
  ])
  approved_vendor_images = toset(concat([
    for image in local.vendor_workload_image_references :
    replace(image, "/:[^/:@]+(@sha256:[a-f0-9]{64})$/", "$1")
    ], [
    # Retain the previously approved PostgreSQL client for a deliberate rollback.
    # Remove after the vacuum Job upgrade and its rollback window are verified.
    "docker.io/library/postgres@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42",
    # Keep the deployed Temporal Cloud SQL proxy restartable during the
    # transition to the newer digest in cloudsql-proxy.yaml. Remove after
    # the deployment and its rollback window no longer use this image.
    "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:e0cbea7b63455c1635d354ef456696d019dd02a5db47bf1994e849823e71ae89",
    # Retain the currently deployed 2.28.2 proxy during the 2.28.3 rollout.
    # Remove after its deployments, Jobs and rollback window are verified.
    "gcr.io/cloud-sql-connectors/cloud-sql-proxy@sha256:e2f76afa419dafa07229fdfe7dfaf5814f68c6e4b82658669ef187d90c9c55d0",
    # The patched first-party server requires attestation. Retain the prior
    # official vendor image only for an image-only rollback, with no migration.
    "docker.io/temporalio/server@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670",
  ]))
}
