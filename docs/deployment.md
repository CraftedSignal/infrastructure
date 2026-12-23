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
`plan` or `apply`. A `plan` is read-only and reports status only; confidential
plan details are not published to logs, summaries, or artifacts. An `apply`
dispatch creates a fresh saved plan and applies that exact plan in the same
protected run. It does not pause for a second approval after displaying a diff,
so selecting `apply` is the operator's authorization to proceed.

Normal plan/apply and scheduled drift checks require the dedicated Terraform
state buckets and access alerts to be prepared. Follow the [state isolation and
migration runbook](terraform-state-migration.md) for the one-time staged process;
do not use its migration actions as routine deployment commands.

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
private, main-only workflow. Follow the [handoff runbook](threat-bot-release-runbook.md)
and the separate
[storage recovery procedure](threat-bot-data-durability.md).

Error reporting retains encrypted report ingestion and direct Slack delivery.
The retired error resolver has no runtime or incident-routing configuration.
Its incident bucket is detached from Terraform with `removed` and
`destroy = false` (Terraform 1.7 or later); this preserves the existing bucket
and objects while leaving their existing lifecycle expiry in effect. Keep that
migration block until all installations have applied the retirement.

Authenticated reviews and deployment jobs require a private repository and
trusted source. Before changing visibility, move privileged execution and its
credentials into an approved private controller, update cloud federation trust,
and drain old runs. The visibility guard does not complete that migration or
sanitize existing history.

See the [Threat Bot production handoff](threat-bot-release-runbook.md) for publication gates, exact release provenance, state compatibility and recovery.
