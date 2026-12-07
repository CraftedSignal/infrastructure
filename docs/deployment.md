# Deployment and releases

## Prerequisites

Use an authorized Google Cloud organization and billing account, separate shared
and workload projects, and a restricted Terraform state bucket. Use the tool
versions declared in the workflows and Terraform files. Local validation also
uses Helm, Ruby, Python 3, and TruffleHog.

Review module inputs with your deployment administrator. Keep backend
configuration, variable values, state, saved plans, and diagnostics outside Git.
Do not reuse reference project, network, disk, or identity values in another
installation.

## Infrastructure changes

Run Terraform through GitHub Actions: open **Actions → Deploy Infrastructure →
Run workflow**, select branch `main`, choose `shared` or `prod`, then choose
`plan` or `apply`. A `plan` is read-only. In a public repository its summary
shows counts by approved resource type and action, without resource identifiers
or values. Unrecognized types are grouped together. Confidential plan details
are not published to logs, summaries, or artifacts. An `apply`
dispatch creates a fresh saved plan. Deletions, replacements and forgetting
managed resources remain blocked. The summary is not a full plan: it shows no
resource identifiers or before/after values and cannot reveal all effects of a
change. Review the merged source and understand that limitation before approval.

For public deployments, an independent configured reviewer must approve the
pending `terraform-review-shared` environment with the exact one-time comment
shown in that root's live Actions logs, alongside the safe plan overview. A production dispatch repeats the process for
`terraform-review-prod` after shared succeeds. After public branch protection is
installed, run `python3 .github/scripts/configure-review-environments.py --apply`
to configure and verify both review environments before enabling execution. It
uses the existing engineering users and forbids self-review and admin bypass.
An approval from the dispatching account,
wrong environment, wrong challenge, unprotected environment or expired review
fails closed. A failed or expired plan causes the workflow to request cancellation, including
any pending review. If GitHub cannot accept the cancellation, cancel the run
manually before retrying. An incorrect or premature approval is rejected; start
a new workflow run to review the plan again.
The saved plan remains on the runner throughout and is applied from the same
file after approval. Its contents and diagnostics are never published to GitHub;
the runner deletes them on exit. GitHub-hosted runner destruction is the final
cleanup boundary if a runner is forcibly terminated. The approval is valid for
30 minutes; rerun attempts must be new workflow runs, not Actions reruns.

While the repository is private, apply continues to require a separately
reviewed private plan fingerprint for each root, matching the exact main commit
and full plan. Set `APPROVED_SHARED_PLAN_SHA256` or
`APPROVED_PROD_PLAN_SHA256` using the output of
`check-production-plan.py --write-approval` on the privately reviewed plan.
Both expire after one hour. Never print or commit the fingerprint.

Normal plan/apply and scheduled drift checks require the dedicated Terraform
state buckets and access alerts to be prepared. The [state isolation and
migration runbook](terraform-state-migration.md) records the completed migration
and recovery context; migration dispatch actions are disabled.

An apply reconciles the complete Terraform root, including drift in all
Terraform-managed resources; the workflow does not use targeted plans. A
production dispatch plans and applies the complete shared root first, then the
complete production root, and stops before production if shared fails. Terraform
is not transactional, so an error may follow partial resource changes and the
two state roots cannot be committed atomically. Actions does not display the
full resource diff. Verify service health and functional behavior afterward.
See the [Terraform operations guide](terraform-operations.md).

## Application releases

The release record is
[`k8s/charts/craftedsignal/release-prod.json`](../k8s/charts/craftedsignal/release-prod.json).
It contains the version, full source commit, and immutable image digest. A release
proposal changes this data through a pull request. Merging the reviewed record
on `main` triggers the configured production deployment path.

Deployment validates the record, rescans the exact registry image, creates or
reuses its Binary Authorization attestation, and deploys that digest with Helm.
A manual production version must match the committed record.

For rollback, propose a previously validated release record through the same
review path. Verify database compatibility first; an image rollback does not
reverse migrations.

## Supporting services and execution

Temporal configuration is in [`k8s/temporal/`](../k8s/temporal/). Review schema
compatibility and committed chart/image versions before upgrades.

Render the standalone Cloud SQL proxy and maintenance manifests through the
same image post-renderer before applying them. Source tags retain readable
versions; admission requires their exact digest-only references. For example:

```sh
python3 scripts/temporal-image-post-renderer.py < k8s/temporal/cloudsql-proxy.yaml | kubectl apply -f -
```

Review the exact vendor digest in the Binary Authorization policy first. Keep
blocking enforcement and the previous digest available during the rollout and
rollback window.

Threat Bot uses `deploy-threat-bot.yml` and the authoritative `k8s/threat-bot/`
manifests. Public application releases are automatic; production remains a
separate reviewed import and rollout. `action=publish` validates the released
GHCR image, mirrors its exact digest to Artifact Registry, and prepares a paired
Deployment/release-record proposal. Review and merge that proposal before
`action=deploy`; deploy consumes only the committed pin and accepts no image
override. The `THREAT_BOT_RELEASE_ENABLED=true` variable explicitly enables this
main-only workflow after the public repository controls are verified. Follow the [handoff runbook](threat-bot-release-runbook.md)
and the separate
[storage recovery procedure](threat-bot-data-durability.md).

Error reporting retains encrypted report ingestion and direct Slack delivery.
The retired error resolver has no runtime or incident-routing configuration.
Its incident bucket is detached from Terraform with `removed` and
`destroy = false` (Terraform 1.7 or later); this preserves the existing bucket
and objects while leaving their existing lifecycle expiry in effect. Keep that
migration block until all installations have applied the retirement.

The proposed download gate (`downloads-prod`, `downloads.craftedsignal.io`) is
disabled by default. When configured, it lets on-prem license holders sign in
and fetch release files. Its source is intended to be the private `downloads`
repository; Terraform holds the infrastructure in
`terraform/modules/downloads`, `terraform/environments/prod/downloads.tf` and
`terraform/environments/shared/downloads.tf`. It is brought up in this order,
because each step needs the one before it:

1. Create the private repository and record its immutable numeric ID in the
   GitHub Actions variable `DOWNLOADS_GITHUB_REPOSITORY_ID`. The shared plan
   fails closed if downloads is enabled without that ID.
2. Create the two GitHub Apps (one reads the releases repository, one reads the
   active-license list) and supply their four App and installation IDs to the
   Actions variables `DOWNLOADS_GITHUB_APP_ID`, `DOWNLOADS_GITHUB_INSTALLATION_ID`,
   `DOWNLOADS_LICENSES_GITHUB_APP_ID` and `DOWNLOADS_LICENSES_GITHUB_INSTALLATION_ID`.
   The production plan fails closed if enabled without numeric values.
3. Set the Actions variable `DOWNLOADS_ENABLED` to `true`, then apply with
   `downloads_container_image` empty. The same switch is used by shared,
   production and drift checks. This creates the registry and
   release identity (shared), and the runtime identity, the two empty secret
   containers and the Firestore database (production). No service, load
   balancer or DNS record exists yet.
4. Add one version to each secret container: the Apps' private keys, out of
   band. Terraform never holds them.
5. Publish an image from `.github/workflows/release.yml` on the downloads
   repository's `main` branch. Only that workflow may assume the publisher
   identity. Review and update the trust binding first if the workflow path changes.
6. Commit its scanned digest as `downloads_container_image`, add the matching
   pin to `tools/runtime-security/config.json`, and apply. This creates the
   service, the load balancer, the managed certificate, the alerts and the DNS
   record; the certificate takes a few minutes to provision once DNS resolves.

Later releases repeat steps 5 and 6. Firestore's TTL policy and composite index
build asynchronously after the apply that creates them.

Deployments are designed to run from the protected main branch of this repository.
Before publication, drain old runs, review retained history and logs, and install
and verify the public repository controls and cloud federation. Authenticated Claude review remains disabled. Runtime-security reporting must remain
disabled until the private archive and its end-to-end public workflow are verified.

See the [Threat Bot production handoff](threat-bot-release-runbook.md) for publication gates, exact release provenance, state compatibility and recovery.
