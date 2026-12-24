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

After a merge to `main`, the successful main `CI` run automatically dispatches
**Deploy Infrastructure** with environment `prod`, action `apply`, and full
scope. CI binds the dispatch to its exact tested commit. The workflow rejects a
malformed or mismatched `expected_revision` before cloud authentication and
rechecks that the source is still current main before applying.

For an explicit plan or recovery dispatch, open **Actions → Deploy
Infrastructure → Run workflow**, select branch `main`, choose `shared` or
`prod`, then choose `plan` or `apply`. The optional `expected_revision` accepts
the exact lowercase 40-character main commit; leave it empty for a manual
dispatch. Existing main-only source and cloud identity checks still apply.

A `plan` is read-only. In a public repository its summary shows counts by
approved resource type and action, without resource identifiers or values.
Unrecognized types are grouped together. Confidential plan details are not
published to logs, summaries, or artifacts. An `apply` creates a fresh saved
plan, checks it, and applies that same file automatically. Deletions,
replacements and forgetting managed resources remain blocked. The summary
shows no resource identifiers or before/after values and cannot reveal every
effect of a change; assess the source before merging.

Both public and private deployments use the same plan safety gates. The
notifier's exact image transition additionally requires its pinned artifact,
fresh vulnerability and secret scans, and Binary Authorization attestation.
The saved plan, JSON and provider diagnostics remain on the runner and are
deleted on exit. GitHub-hosted runner destruction is the final cleanup boundary
if a runner is forcibly terminated.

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

## Optional feed reader identity

The shared input `feed_reader_runtime_identity_ready` defaults to `false`. Its
nonsecret repository variable `FEED_READER_RUNTIME_IDENTITY_READY` is forwarded
only to shared plan/apply and shared drift. Set it to `true` only after a
verified production reader deployment has created the service account
`feed-reader-prod@craftedsignal-prod.iam.gserviceaccount.com`. The marker adds
the existing production Storage object GET-only perimeter rule; it does not
create the identity, deploy an image, grant IAM, or activate API/website routes.

Keep it false while `feed_reader_image` is empty. ACM rejects nonexistent
principals, so an inactive optional reader must not block unrelated full
infrastructure applies. Reader deployment and public route activation retain
their separate production inputs and verification requirements.
