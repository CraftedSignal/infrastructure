# gcp-infrastructure/terraform/modules/security/locals.tf

locals {
  runtime_service_account_emails = {
    app      = google_service_account.app.email
    worker   = google_service_account.worker.email
    temporal = google_service_account.temporal.email
  }

  application_encryption_runtime_services = var.application_encryption.grant_runtime_service_accounts ? toset([
    for service in var.application_encryption.runtime_services : service
    if contains(keys(local.runtime_service_account_emails), service)
  ]) : toset([])

  create_key_broker_service_account = var.application_encryption.create_key_broker_service_account
  key_broker_service_account_email  = local.create_key_broker_service_account ? google_service_account.key_broker[0].email : var.application_encryption.key_broker_service_account_email
  key_broker_service_account_name   = local.create_key_broker_service_account ? google_service_account.key_broker[0].name : "projects/${var.project_id}/serviceAccounts/${var.application_encryption.key_broker_service_account_email}"

  confidential_space_attestation                   = var.application_encryption.confidential_space_attestation
  confidential_space_attestation_enabled           = local.confidential_space_attestation.enabled
  confidential_space_workload_identity_pool_id     = coalesce(local.confidential_space_attestation.pool_id, "craftedsignal-${var.environment}-attest")
  confidential_space_workload_identity_provider_id = local.confidential_space_attestation.provider_id
  confidential_space_signature_assertions          = [for fingerprint in local.confidential_space_attestation.signing_key_fingerprints : "ECDSA_P256_SHA256:${fingerprint}"]
  confidential_space_allowed_service_account_emails = (
    length(local.confidential_space_attestation.allowed_service_accounts) > 0 ?
    local.confidential_space_attestation.allowed_service_accounts :
    [local.key_broker_service_account_email]
  )
  confidential_space_workload_identity_conditions = concat(
    length(local.confidential_space_attestation.allowed_image_digests) > 0 ? [
      "assertion.submods.container.image_digest in ${jsonencode(local.confidential_space_attestation.allowed_image_digests)}",
    ] : [],
    length(local.confidential_space_signature_assertions) > 0 ? [
      "${jsonencode(local.confidential_space_signature_assertions)}.exists(fingerprint, fingerprint in assertion.submods.container.image_signatures.map(sig, sig.signature_algorithm + ':' + sig.key_id))",
    ] : []
  )
  confidential_space_attestation_conditions = concat(
    [
      "assertion.swname == 'CONFIDENTIAL_SPACE'",
      "'STABLE' in assertion.submods.confidential_space.support_attributes",
      "assertion.submods.gce.project_number == '${var.project_number}'",
    ],
    length(local.confidential_space_workload_identity_conditions) > 0 ? [
      "(${join(" || ", local.confidential_space_workload_identity_conditions)})",
    ] : [],
    length(local.confidential_space_allowed_service_account_emails) > 0 ? [
      "assertion.google_service_accounts.exists(sa, sa in ${jsonencode(local.confidential_space_allowed_service_account_emails)})",
    ] : []
  )
  confidential_space_attestation_condition = join(" && ", local.confidential_space_attestation_conditions)
}
