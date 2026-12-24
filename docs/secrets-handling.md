# Production secret ownership

Terraform manages secret containers, IAM, and runtime references; authorized
bootstrap and rotation processes own production secret values. After the
non-destructive state migrations are applied, Terraform will no longer persist
`MASTER_SECRET`, the application license, or error-reporting private-key/webhook
payloads. The migrations preserve existing Kubernetes or Secret Manager
objects. Temporal's credential remains Terraform-managed until its chart and
deployed configuration are verified.

## Runtime credentials

No automatic credential rotator is deployed. Production does not opt these
secrets, including optional download App keys, into periodic manual reminders.
The ownership below describes deliberate changes and incident recovery; it does
not promise unattended rotation. Preserve historical decryption and signing
compatibility when planning key changes.

- `craftedsignal-credentials` remains mounted by the server, worker, and
  migration Job. `MASTER_SECRET` is required for sessions, Temporal payload
  encryption, and tenant credential encryption. Do not regenerate it without a
  separately planned rekey/session migration. Its value must be maintained by
  the designated runtime secret owner, not routine Terraform.
- `craftedsignal-license` remains mounted by the server and worker, but not the
  migration Job. Its existing value is preserved and the production root no
  longer reads or writes the Kubernetes copy. Bootstrap and rotation tooling
  owns the Secret Manager version and the runtime Kubernetes copy. Establish
  and verify the external runtime rotation owner before rotating or removing
  the Kubernetes Secret.
- The pinned Temporal chart still references `temporal-db-credentials`. Its
  generated password and Secret remain Terraform-managed until the chart values
  are migrated, rendered, and the deployed release is verified to stop using
  them. Do not remove the Secret before that verification.
- Error-reporting private-key and webhook versions are managed by the
  error-reporting bootstrap/rotation process. Terraform retains the secret
  containers, IAM, and Cloud Run secret references, not duplicate versions.
- The download gate reads two GitHub App private keys,
  `downloads-github-app-private-key-prod` and
  `downloads-licenses-github-app-private-key-prod`. Their versions are added
  and rotated out of band by the owner of those Apps; Terraform creates the
  containers, grants the `downloads-prod` runtime identity access to exactly
  these two, and references `latest` from Cloud Run. A rotated key reaches the
  service with its next revision or cold start.

## Write-only alert credentials

The monitoring and error-reporting Slack channels read their Secret Manager
tokens ephemerally and send them only through the provider's write-only token
field. Shared Terraform no longer receives Slack or license payload inputs;
bootstrap and rotation tooling writes those versions directly to Secret
Manager. After rotating a channel token, submit the new numeric Secret Manager
version in `terraform/modules/ephemeral_inputs/main.tf` through a reviewed pull
request. Increment the matching non-secret GitHub repository variable so
Terraform refreshes the write-only field after that change:

- `SLACK_WEBHOOK_TOKEN_REVISION`
- `ERROR_REPORTING_SLACK_WEBHOOK_REVISION`

Cloudflare credentials are ephemeral Terraform inputs and are supplied only to
production plan/apply and production drift-check steps. Public Terraform
modules are fetched without a repository token.

## Remaining dispatch-token migration

The feed-notifier service source is not present in this checkout, while its
deployed executable still expects the shared dispatch bearer. Cloud Scheduler,
Threat Bot, and the threat-feed GitHub workflow still depend on that receiver
contract. Do not remove the token or its Terraform Secret Manager access until
the service can validate identity-authenticated private dispatch for every
caller and the public subscription routes remain verified.

## State and history

The `removed` blocks take effect only after a production Terraform apply via
the controlled deployment workflow (not an ad-hoc `terraform state rm`). Follow
the [state migration runbook](terraform-state-migration.md) and its backup,
concurrency, and audit prerequisites. They
do not erase older remote-state versions, backups, saved plans, or retained Git
refs. Review and expire those artifacts under the approved retention and
confidentiality process; do not delete cryptographic recovery material without
an approved recovery plan.
