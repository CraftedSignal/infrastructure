# Terraform operations

A successful main `CI` run automatically dispatches a full production apply
after each merge. That dispatch carries the exact tested `expected_revision`;
the deployment rejects a malformed or mismatched revision before obtaining
cloud credentials. The normal workflow also requires current main before
making changes.

For an explicit plan or recovery dispatch:

1. Open **Actions → Deploy Infrastructure → Run workflow**.
2. Select branch `main`.
3. Choose the environment (`shared` or `prod`) and action (`plan` or `apply`).
4. Optionally enter the exact lowercase 40-character main `expected_revision`.
5. Select **Run workflow** and follow the run in Actions.

A `plan` checks the complete Terraform root for the selected environment and is
read-only. An `apply` creates a fresh full plan and applies that exact saved plan
in the same run; it reconciles drift for all Terraform-managed resources in
that root. A production dispatch runs the full shared plan/apply before the
full production plan/apply, and production stops if shared fails. Passing plan
and image verification gates permit the apply automatically.

Plan files, state and provider diagnostics remain private to the runner and
are removed after the job; never publish them in logs, PRs, summaries or
artifacts. Before apply, both roots inspect the saved plan privately and reject
managed resource deletions, replacements, forgetting resources, malformed
plans and unknown action sequences. The check reports status only. The
notifier image transition also verifies the exact artifact and fresh scans,
then rechecks its plan scope and attestation before applying the saved plan.
Normal plans, applies and scheduled drift checks remain blocked until both
dedicated state backends have been migrated and their audit alerts verified.

Terraform is not transactional: a provider failure can occur after some
resources have already changed, and shared and production use separate state
roots. A successful apply reconciles the complete plan, but no workflow can
promise rollback-style atomicity across all resources or both environments.

## Local configuration checks

Use `scripts/terraform-offline-check.sh shared` or
`scripts/terraform-offline-check.sh prod` to initialize providers and validate a
root without its backend. The helper uses a temporary Terraform data directory
and home, removes inherited cloud credentials and Terraform CLI arguments, and
cleans up afterward. Provider or module downloads may still use the network.
It accepts no plan, apply, state or additional Terraform arguments.

For routine live plans and applies, use the GitHub workflow above. Running
Terraform against either backend with local user Application Default Credentials
accesses state as that user and correctly triggers the unexpected-access alerts.
The helper is opt-in: it cannot intercept someone running `terraform` directly.
Emergency manual access must follow the approved incident procedure and is
expected to generate alerts; never suppress the alerts or add standing access
just to avoid them.

## Dependabot

Dependabot updates continue through pull requests and the regular `CI`
workflow. Terraform formatting, initialization without a backend, validation,
and security-default tests run without production state or cloud credentials.
Dependabot does not plan or apply live infrastructure. Review and merge a
passing dependency PR. Main CI then starts the automatic production deployment
path.

## Image digests and JSON records

Terraform does not refresh image digests automatically on every apply. The
committed immutable digest is the approved artifact identity; update it only as
part of a reviewed release or image upgrade. The `filesha256` used for the
Temporal post-renderer is a checksum of that script, so it remains stable until
the script itself changes. Provider lockfile hashes verify provider packages;
they are not deployment image pins.

Keep the tracked JSON files. They are small, machine-validated contracts with
separate consumers:

| File | Purpose |
| --- | --- |
| `k8s/charts/craftedsignal/release-prod.json` | Reviewed application version, source commit and immutable image digest; consumed by release validation and deployment. |
| `k8s/threat-bot/release-prod.json` | Threat Bot source/release and validation evidence paired with its deployment manifest. |
| `.github/repository-security.json` | Desired GitHub repository security policy consumed by the repository-security tool. |
| `tools/runtime-security/config.json` | Runtime inventory scope and image-pin sources consumed by the security scanner. |
| `tools/threat-bot-recovery/utility-record.json` | Recovery utility image, build and attestation provenance used by its runbook. |

These records are not Terraform-generated caches or a collection of hashes to
rotate. Removing them would weaken or break their respective validation and
deployment paths.
Local production plans also require an explicit private `authorized_networks` input. An explicit empty list removes all public control-plane IP clients; an omitted value is rejected. Use the reviewed current networks unless that access change is intended.

## Optional feed reader identity

Shared plan/apply and shared drift read the nonsecret
`FEED_READER_RUNTIME_IDENTITY_READY` repository variable. Keep its default
`false` until the production reader service account exists and is verified;
then enable only the existing get-only perimeter path. See the [reader
identity sequence](deployment.md#optional-feed-reader-identity) for the separate
deployment and public route activation requirements.
