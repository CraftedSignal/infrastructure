# Threat Bot production handoff

`CraftedSignal/threat-bot` is configured to publish SemVer releases and images at
`ghcr.io/craftedsignal/threat-bot`. This private infrastructure repository owns
production manifests, cloud access, storage and rollout. Infrastructure imports
that released image; it does not rebuild application source.

**Deploy Threat Bot** is the sole production workflow, using `k8s/threat-bot/`
as its authoritative manifests and runtime scanner pin. It retains the explicit
`THREAT_BOT_RELEASE_ENABLED=true` gate and separate `publish` (validate, mirror
and propose) and `deploy` operations. The duplicate legacy manifests, private
source workflow, pin helper and workflow-specific federation grants have been
retired. Persisted `ti-bot` runtime and storage identities remain unchanged.
An application release or merged pin does not change production by itself.

## Publication and activation gates

When enabled and admitted by its environment, the application release workflow
is configured to publish from `main`, starting at `v0.1.0`: patches by default,
minor versions for `feat`, and major versions for breaking changes. Infrastructure
accepts only stable `vMAJOR.MINOR.PATCH` releases with the required GitHub provenance
attestations. It verifies the exact
signer workflow, source SHA and `refs/heads/main` source ref. Manual tag releases
can still package the application; a tag-ref attestation alone does not make
one eligible for this production handoff.

First verify public source, release and GHCR access; successful hosted release
checks; branch protections; and the existing GCP Workload Identity Federation
trust. The default hosted import requires working private Actions billing. An explicitly
authorized local operator may use the [schema 3 operator handoff](../tools/threat-bot-release/README.md)
with the same genuine release provenance and admission controls. Local builds
and invented run IDs are not substitutes for the attested release.
GitHub attestations require a public source repository on Free/Pro/Team, or
GitHub Enterprise Cloud for private/internal source. A private staging repository
on an unsupported plan cannot produce the required attestations. Source
publication remains a separate approved operation; do not weaken verification
to work around plan or visibility requirements. This prepared handoff still
requires public source and release access regardless of the account plan.

The producer publishes `release-record.json` and `image-digest.txt`; the former
and the image digest must have GitHub build provenance from
`CraftedSignal/threat-bot/.github/workflows/release.yml`.

No cross-repository write token or deployment credential belongs in the public
application repository. The unprivileged validation job uses its read-only
GitHub token for public release and attestation reads. GHCR must be public for
anonymous registry inspection, scanning and copying. A first GHCR push creates
a private package by default, even when source is public. The package owner must
explicitly make it public and verify an anonymous digest pull before enabling
this handoff. The infrastructure repository's `GITHUB_TOKEN` does not implicitly
gain access to a different repository's private package. Keeping GHCR private
would require a separately reviewed package Actions read-access grant to
`CraftedSignal/infrastructure`, `packages: read`, and scoped registry login in
both jobs; this workflow deliberately has none of those private-package paths.
Do not add a broad PAT as a fallback.

The publisher and deployer
retain the existing main-ref OIDC subject
`repo:CraftedSignal/infrastructure:ref:refs/heads/main`, with no environment
override. All privileged jobs require a private infrastructure repository.

The production image remains in Artifact Registry for the existing GKE pull
identity, runtime scanner and Binary Authorization integration. The publisher
uses the preinstalled Docker CLI and [Buildx imagetools create](https://docs.docker.com/reference/cli/docker/buildx/imagetools/create)
to copy the GHCR image, including an OCI index when present. Its metadata-file
digest must equal the attested upstream digest; `--prefer-index=false` avoids
converting a single-platform manifest into an index. An incompatible registry
conversion fails the import; there is no rebuild or Docker save/load/repush
fallback. GKE needs no GHCR credential. Existing publisher, deployer, registry
and KMS key version 2 remain in use. Verify the live admission policy
independently: the module default is audit-only, and an attestation does not
establish blocking enforcement.

Before enabling the canonical workflow, review the real paired release proposal,
reconcile configuration with production intent, and complete the verified
production backup/restore rehearsal. The runtime scanner follows the canonical
manifest, and the former private-source workflow cannot act as a fallback.
Historical bootstrap records cannot authorize a canonical deployment, even when
the variable is enabled.

Each canonical proposal binds the validated ConfigMap file SHA-256 into
`spec.template.metadata.annotations[threat-bot.craftedsignal.io/config-sha256]`.
Pin validation requires this annotation to match the release record and exact
configuration bytes. A configuration-only change therefore starts a new
`Recreate` rollout even when the image is unchanged; repeating an identical
image/configuration tuple leaves the pod template unchanged.

The public application now publishes automatic releases from `main`; its first
release is `v0.1.0`. Public source and package access are separate controls, so
verify anonymous GHCR access for every handoff. Automatic release publication
does not authorize skipping the infrastructure review, recovery or admission
checks described below. Producer notice packaging and completeness are separate
artifact concerns; the importer verifies provenance, image identity and its
existing vulnerability policy without asserting notice completeness.

## Import the exact released image

1. Dispatch the private infrastructure workflow on `main` with the published
   stable version:

   ```sh
   gh workflow run deploy-threat-bot.yml --repo CraftedSignal/infrastructure \
     --ref main -f action=publish -f version=v0.1.0
   ```

   For a configuration change, leave the configuration PR unmerged and add
   `-f configuration_revision=<full-reviewed-commit-SHA>`. The commit must be a
   branch head in `CraftedSignal/infrastructure`. Trusted workflow code on main
   fetches only `k8s/threat-bot/configmap.yaml` as data, validates it with the
   exact released image offline, and seals its actual bytes and hash with the
   candidate. Candidate workflows and source are never checked out or executed.
   The proposal includes that exact ConfigMap alongside its paired image and
   release record, so CI can validate all three together before merge. An empty
   revision uses main's current configuration. Deployment accepts no revision
   override and still requires the committed configuration hash to match.

   `publish` now imports a release; it does not build or release the application.
   No `latest`, abbreviated SHA, prerelease or arbitrary image override is accepted.
2. The `validate-release` job has `contents: read` and no cloud identity. It
   resolves the release tag to a full source commit reachable from public `main`,
   downloads the published release record and digest file, and verifies the
   record's GitHub attestation against the release workflow and exact main source
   SHA. The record must identify the canonical GHCR digest and `linux/amd64`.
3. It verifies GitHub provenance for that exact image digest using the same
   workflow/source policy, then inspects its architecture and OCI source,
   revision and version labels. It pulls the digest for offline version and
   complete production configuration smoke tests, with networking disabled and
   the existing read-only/capability restrictions. Workload durability, network
   and RBAC checks remain required; pull-request CI validates Kubernetes schemas.
   Application test, race, vet and build checks run in the producer pipeline.
   Infrastructure imports the released image and never executes source build
   tools or `make licenses-check`; it does not establish notice completeness.
4. The existing Trivy vulnerability/secret policy scans the released digest
   before any cloud credential is granted. It records findings privately and
   fails on fixed HIGH/CRITICAL findings. Raw reports remain runner-local and are
   deleted, never uploaded or printed. Operators review unfixed findings privately.
   Validated upstream identity and the production configuration hash are sealed
   into a one-day immutable metadata artifact.
5. The separate publisher downloads that exact artifact by ID and verifies its
   checksums and producer-bound source, infrastructure and image identities
   before cloud authentication. It neither checks out nor executes application
   source or the container. It scans the exact GHCR digest again, uses
   `docker/login-action` with the short-lived publisher token and automatic
   logout, then copies it to
   `europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot:vX.Y.Z`
   with Docker Buildx. The metadata-file digest must match the upstream digest;
   no separate registry-copy tool or persistent credential file is used.
6. The publisher produces a three-day `threat-bot-release-proposal` artifact
   containing the proposed Deployment, release record and paired patch. It has no
   repository write permission and does not deploy. Review the source SHA, stable
   version, upstream attested record, identical GHCR/Artifact Registry digest,
   configuration hash and existing state identities. Merge all proposed canonical
   files through the normal maintainer review process. If configuration changes
   after validation, import a new proposal against the new reviewed revision.
7. Separately dispatch `action=deploy` on infrastructure `main`, leaving `version`
   empty. Before cloud authentication, deployment requires a reviewed GHCR import
   record, verifies that manifest/source/configuration agree, and requires the
   Artifact Registry digest to equal the upstream GHCR digest. It scans that
   committed digest and creates or reuses its Binary Authorization attestation.
   It accepts neither source nor image overrides nor proposal artifacts.
8. Before the `Recreate` rollout, an already-authorized operator runs the
   [read-only runtime Secret preflight](../tools/threat-bot-release/README.md#verify-runtime-secret-prerequisites-before-rollout)
   against the reviewed Deployment and explicit production context. Required
   environment Secret keys must exist and be nonempty, including
   `NOTIFIER_DISPATCH_TOKEN` when `notifier.url` is configured. Optional references
   remain optional. This check prints no values and does not provision or rotate
   credentials; the CI deployer receives no Secrets, Jobs or pod-exec permission.
   Complete the approved runtime configuration preflight as well: key presence
   alone does not prove valid credentials or service availability.
9. CI applies only ConfigMap, Deployment, PVC and ServiceAccount and waits up to
   twelve minutes for readiness. Namespace, StorageClass, RBAC, network policies,
   LimitRange and ResourceQuota remain operator-owned; see the
   [workload boundaries](../k8s/threat-bot/README.md). Verify rollout success and
   the running pod digest before claiming deployment. A committed record shows
   intent; an unsuccessful rollout remains a recovery task.

The publisher uses `sa-ti-publish@craftedsignal-shared.iam.gserviceaccount.com`;
the deployer uses `sa-deploy-prod@craftedsignal-prod.iam.gserviceaccount.com`.
Both retain `contents: read`. Production workflows share the non-canceling
`production-changes` concurrency group with Terraform and application changes.

Schema 2 release records retain the attested upstream release metadata and a
separate infrastructure validation identity/configuration hash. They do not
claim infrastructure built the image. The Artifact Registry digest must remain
identical to GHCR. Schema 1 historical build records remain readable for audit;
the deployment gate accepts schema 2 hosted validation or schema 3 explicitly
authorized local-operator validation. Schema 3 retains actual tooling SHA/UTC and
a principal hash; its raw operator identity and complete evidence remain private.
The hosted schema 2 path and genuine numeric run identity remain unchanged.
Historical bootstrap records retain unknown historical hashes explicitly as
unknown; they remain audit material and cannot pass the canonical deployment gate.

Configuration explicitly targets `https://feed.craftedsignal.io`,
`CraftedSignal/threat-feed`, branch `main`, author `threat-bot`, email
`threat-bot@users.noreply.github.com`. Feed monitoring remains explicit. Offline
validation uses benign notifier/Brave placeholders; it does not establish runtime
Secret provisioning or GitHub App, notifier, provider or model availability.

References: [GHCR access and visibility](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry),
[attestation plan prerequisites](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations),
[GitHub attestation verification](https://cli.github.com/manual/gh_attestation_verify)
and [Skopeo digest-preserving copy](https://github.com/podman-container-tools/skopeo/blob/main/docs/skopeo-copy.1.md).

## Legacy compatibility map

These names are persisted identities, not unfinished cosmetic renames. Do not
rename or recreate them during the source transition.

| Surface | Stable identity |
| --- | --- |
| Namespace, Deployment, container, ServiceAccount | `ti-bot` |
| Deployment selector and pod label | `app.kubernetes.io/name=ti-bot` |
| ConfigMap; Secrets | `ti-bot-config`; `ti-bot-secrets`, `ti-bot-github-token` |
| PVC and access | `ti-bot/ti-bot-data`, ReadWriteOnce, 1 GiB |
| Current PV / zonal disk | Discover from the bound PVC; preserve `ti_bot_data_disk_name` and `ti_bot_data_disk_zone` inputs |
| Restore StorageClass | `ti-bot-retain-rwo`; do not add it to the already-bound PVC |
| Database and owner | `/app/data/data.db`, UID/GID/fsGroup 1000 |
| Rollout mode | one replica, `Recreate`; no overlapping SQLite writers |
| Workload IAM identity | Preserve the current ServiceAccount annotation and corresponding Terraform IAM member |
| Workload identity member | Preserve the project-specific member ending in `[ti-bot/ti-bot]` |
| GitHub App / installation | Preserve the explicitly configured IDs; obtain operational access privately |
| App key mount | `/app/secrets/github-app-key.pem` |
| Batch bucket | Preserve the configured batch bucket and its Terraform resource identity |
| Desired image and source | The reviewed [canonical manifest](../k8s/threat-bot/deployment.yaml) and paired [release record](../k8s/threat-bot/release-prod.json); verify the running digest after rollout |

`terraform/environments/prod/threat_bot.tf` is a file rename, not a state move.
Its resource/data addresses retain `ti_bot_batch`, `ti_bot_batch_ti_bot`,
`ti_bot_batch_vertex_ai`, `ti_bot_data`, and `ti_bot_data_snapshots`. Existing
`module.security` resources/output names, IAM filters, snapshot policy names,
bucket labels, and `ti_bot_data_disk_name`/`ti_bot_data_disk_zone` inputs remain
unchanged. No `terraform state mv`, import, destroy, or resource replacement is
needed for this naming transition.

Cloud alert and service-account display names and metric/filter identifiers
remain at their existing values. Automated error-resolver routing has been
retired; encrypted error reporting delivers directly to Slack. Existing cloud
display labels can be updated separately once provider behavior and operational
consumers are verified.

Operator commands must match the deployed binary: the retained legacy image
uses `ti-bot`, while canonical images use `threat-bot`. Neither release CI nor
the namespace deploy role receives pod-exec access. Use the existing approved
private operator process for inspection and recovery.

Protocol identities are also durable: preserve brief/STIX identifiers, content
paths, event IDs, AES/HKDF derivation domains, and the production public wrapping
key. Neither the repository rename nor a recovery operation is a key rotation.
Changing an author display name does not authorize rewriting published IDs or
existing public feed history.

## Pausing Threat Bot

Some maintenance needs the bot stopped, because SQLite allows one writer. With
zero replicas the public feed stops too, so a pause has to end even when the
person or script that started it cannot finish. `ti-bot-keeper` runs in the
cluster and sees to that: it starts the bot again when a pause has lasted too long.

| You need | Do this |
| --- | --- |
| Up to one hour | `kubectl scale deployment/ti-bot -n ti-bot --replicas=0`, and `--replicas=1` when done |
| Longer, up to 24 hours | First ask for it, with a time in UTC: `kubectl annotate --overwrite deployment/ti-bot -n ti-bot craftedsignal.io/pause-until=2027-01-31T18:00:00Z`. Then scale to 0. When done, scale to 1 and withdraw the request, or it also stretches the next pause: `kubectl annotate deployment/ti-bot -n ti-bot craftedsignal.io/pause-until-` |
| Stopped until further notice, or for a database restore | Scale `deployment/ti-bot-keeper` to 0 first, then the bot. Nothing starts the bot again until you set both back to 1 |

- The keeper looks every five minutes. It never starts the bot while any other job
  or pod in the `ti-bot` namespace is unfinished, so work inside a maintenance job
  is safe however long it takes. Nothing holds the bot back between two jobs: ask
  for more time if several of them may pass the hour.
- It ignores a time it cannot read, and then the one-hour limit applies.
- "TI-Bot Unavailable" opens about 15 minutes into a pause and repeats every four
  hours until the bot runs. Snooze it in Cloud Monitoring for a longer planned pause.
- To see what the keeper is waiting for:
  `kubectl logs -n ti-bot deployment/ti-bot-keeper --tail=20`.

An administrator installs or updates it with
`bash k8s/admin/bootstrap-threat-bot-deployer-rbac.sh --execute`; merging alone does
not. Its last log line then shows whether it can reach the cluster API:
`could not check Threat Bot` means it cannot.

## Pre-deploy backup and offline restore test

Follow [the disk durability procedure](threat-bot-data-durability.md) for the
existing retained disk and scheduled snapshots. A disk snapshot is
crash-consistent; it does not replace a verified SQLite-consistent backup before
an application/schema change.

Use a trusted operator environment with a reviewed, digest-pinned SQLite/Python
utility and access to the existing mounted volume. The application runtime is a
minimal image without a shell or sqlite CLI; do not install tools in it. Never
copy only a live `data.db` while dropping its `-wal` sidecar. Use SQLite's
[online backup API](https://www.sqlite.org/backup.html), or stop the sole writer,
wait for termination and cleanly close/checkpoint the database before copying.

The following operator example uses the backup API, fails if the destination
already exists, and verifies the snapshot. Use an encrypted, access-controlled
backup destination outside the source PVC; it may contain private operational
state. Substitute reviewed local mount paths before execution:

```python
from pathlib import Path
from contextlib import closing
import sqlite3

source = Path('/source/data.db')
backup = Path('/backup/threat-bot-before-upgrade.db')
with backup.open('xb'):
    pass
backup.chmod(0o600)
try:
    with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as src:
        with closing(sqlite3.connect(backup)) as dst:
            src.backup(dst)
            assert dst.execute('PRAGMA integrity_check').fetchone() == ('ok',)
except BaseException:
    backup.unlink(missing_ok=True)
    raise
```

Record the backup checksum, source image/digest, UTC time, schema version, PVC/PV
and disk handle in the private change ticket. Retain the original backup and
make a separate writable copy for rehearsal; startup can migrate its schema.

For the isolated application rehearsal, mount only that copy and a minimal
configuration like this into the candidate image:

```yaml
db:
  path: /restore/data.db
pipeline:
  auto_publish: false
```

Run `threat-bot -config /restore/config.yaml drafts list` using a local container
with `--network none`, a read-only root filesystem, UID/GID 1000, no production
service account or credential mounts, no inherited provider/GitHub/notifier
environment, and only the restored directory writable. Use the image's normal
entrypoint (container arguments begin with `-config`). Validate integrity before
and after, inspect cursor/draft/publication/outbox state, and compare expected
counts against the backup. Publication is disabled by configuration, the local
command, absent credentials and the network boundary. Never invoke `run`,
`check-llm`, approve-with-publish, replay, republish or bundle publishing commands
in a restore drill. A synthetic local drill validates the procedure only; it
does not prove the most recent production backup can be restored.

During a real database restore, first [stop the keeper and then the existing
writer](#pausing-threat-bot), and wait for termination. A keeper left running would
start the old bot on the disk you are preserving.
Restore to a new retained disk/claim, preserve the original, and change the claim
binding only through a reviewed recovery change. Keep `/app/data`, UID/GID 1000,
one replica and `Recreate`. Verify pending outbox/publication state before
restoring credentials or enabling publication, then attach the backup schedule
to the verified replacement disk.

## Rollback and incident fixes

Reverting an image digest is safe only if that binary supports the current
SQLite schema. An upgrade may perform forward-only migrations; check the exact
migration before rollback. Restore the matching pre-upgrade database into a
separate disk when schema compatibility is not proven. A database restore can
reintroduce pending delivery records, so reconcile notifier/publication outboxes
before enabling external access. GitHub feed commits and delivered notifications
are external side effects: rolling back SQLite or an image does not undo them.
Use reviewed, explicit feed corrections; do not rewrite public history as a
side effect of restoring the bot.

Implement incident fixes in `CraftedSignal/threat-bot`, publish through its
automatic release workflow, and import the exact attested release through this
runbook. Use the historical private source repository only as reference
material; its retired infrastructure workflow and pin helper provide no
production fallback. Do not silently change the workflow source repository,
use a floating sibling checkout, or restore an organization-wide checkout
token. Any rollback still requires a reviewed paired image/record proposal,
current configuration validation, a compatible database or verified recovery,
and the existing digest/scan/Binary Authorization controls.
