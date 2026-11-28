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
    ], [
    for container in yamldecode(file("${path.module}/../../../k8s/base/vacuum-analyze-job.yaml")).spec.template.spec.containers : container.image
  ])
  approved_vendor_images = toset([
    for image in local.vendor_workload_image_references :
    replace(image, "/:[^/:@]+(@sha256:[a-f0-9]{64})$/", "$1")
  ])
}
