# Runtime artifact security

This is a read-only daily check of the production GKE cluster and Cloud Run
services/jobs in `craftedsignal-prod` and `craftedsignal-shared`, region
`europe-west1`. It does not build, execute, publish or deploy scanned images.
It has no automatic remediation or external messaging integration. A separate
GitHub job reconciles private infrastructure issues from sanitized reports.

The workflow is **not operational until dedicated authentication, network
access and a real successful inventory/scan have been verified**. It never falls
back to a deployment service account. Private hosted Actions billing blocks
still apply when using the hosted runner.

## Inventory and policy

* GKE uses observed container `imageID` and the node's OS/architecture. It includes
  regular, init and ephemeral containers of live pods, including sidecars.
  Completed pods are excluded. Missing/waiting containers fail coverage. A bare
  containerd ID is accepted only if it equals an explicit declared digest;
  otherwise the collector refuses to guess a registry manifest from a config ID.
* Cloud Run includes revisions receiving traffic and tagged revisions accessible
  with zero traffic. These are **serving revisions**, which may have zero live
  instances. Idle job templates are separately marked `configured_job`; active
  execution tasks are `running_task`. No current tag lookup is substituted for an
  observed immutable reference. Mutable image refs fail coverage. Cloud Run's
  documented platform is `linux/amd64` regardless of the scanner runner's CPU.
  Before enumerating each configured scope, a fresh read-only Service Usage GET
  checks `run.googleapis.com`. Only `ENABLED` permits enumeration. A verified
  `DISABLED` state is recorded as `not_applicable` in both inventory and summary:
  Google documents that disabling the Cloud Run API deletes its associated
  resources. Permission errors, unavailable responses and unknown states remain
  incomplete; a Run API error alone never proves an empty scope. This requires
  `serviceusage.services.get` and never enables or disables an API. Unfinished
  executions/tasks that are reconciling fail coverage rather than trusting
  potentially stale running counts or image fields.
* GKE system-namespace addon reconciliation labels give a separate
  `google-managed-addon` attribution. Other images are explicitly
  `customer-or-unclassified`. All images remain in inventory. The selected
  daily scope scans our applications and third-party images we deploy, such as
  Temporal and Cloud SQL Proxy. **Google-managed GKE system images are excluded
  from vulnerability scanning**, with exact digest/platform, uses and reason
  retained separately. Exclusion requires both a known GKE distribution registry
  path and every use in an explicitly recognized GKE system namespace. Labels or
  namespace alone never exclude an arbitrary image; shared images used in an
  application namespace stay in scope. Unknown images remain scan targets.
  Google-managed control-plane/host images
  are outside the container APIs; this also does not cover Compute Engine VMs,
  other projects/regions, dormant GKE workload templates or completed jobs.
* Actual digest/platform pairs are deduplicated, retaining their workload uses.
  All observed known first-party artifacts are compared with their current Git
  pins. Missing required app/Threat Bot/notifier artifacts, drift or untracked
  first-party repositories fail. First-party pins currently describe single
  platform manifests; a future index/child-manifest mismatch needs explicit
  verification rather than silently accepting a different digest.
* Every HIGH/CRITICAL vulnerability in the selected scan scope fails, including vulnerabilities with no
  fixed version. Lower severities and unfixed status remain in sanitized reports.
  Missing images, API gaps, races, architecture/digest mismatches, stale DBs,
  undetectable packages and scanner failures for selected targets all fail coverage.
  Summary counts distinguish total inventory, expected scan targets and excluded
  Google-managed images. A complete scoped scan is not a claim that excluded
  images are vulnerability-free. A failed coverage check is never a clean result.

Trivy 0.75.0 reads remote image bytes with an explicit runtime `--platform`.
It uses a new private cache each run, fetches the current vulnerability DB and
rejects DB metadata older than 24 hours. Java metadata is fetched on demand into
that fresh cache. Scans run sequentially, without a Docker daemon or emulation.
An explicit empty ignore/config file and cleared `TRIVY_*` overrides prevent a
runner/repository ignore setting from silently suppressing risk.

API requests/commands have deadlines, response/item/page caps and a 10-minute
inventory deadline. Scans have a four-minute per-image timeout and 30-minute
scan window; the workflow has a 45-minute total timeout. Maximum 128 distinct
digest/platform targets. A snapshot can race a rollout; inconsistent task or
container inventory fails and requires a later fresh run.

Raw cloud responses and raw Trivy JSON (which contains image environment and
history) are never uploaded or printed. Only selected identity/coverage fields
and package/CVE/version/severity findings are written. Credential/cache/raw
scan files live under a private temporary directory, removed on exit. The
scanner owns each CLI process group and cleans up descendants even if the
command leader exits first. SIGTERM unwinds process and temporary-directory
cleanup; SIGKILL cannot run Python cleanup, so the workflow also removes its
private scratch path in its final cleanup step. Gcloud uses a new private,
per-job `CLOUDSDK_CONFIG` under `RUNNER_TEMP`, removed by the workflow's `always()`
cleanup step; the runner's shared default gcloud credentials/config are not
modified. The pinned GKE credentials action writes a separate workspace
kubeconfig containing a short-lived bearer token. The same cleanup step removes
only that action's exact output file, preserving the runner's default kubeconfig.
The pinned auth action's post step removes its own generated WIF credential
file. Each run requires a disposable runner; runner disposal also
limits credential retention if abrupt loss or SIGKILL prevents cleanup. Compressed sanitized reports transfer to the separate report job through bounded
private job outputs; artifact storage is not required. Report restoration and
independent scope/count validation must succeed before an issue can close.
A missing or oversized transfer fails coverage. GitHub run/log retention applies
to the transferred sanitized data. Optional artifact archives require
`RUNTIME_SECURITY_ARTIFACTS_ENABLED=true`, retain reports for three days, and fail
the job if that explicitly enabled upload fails. Raw API/image configuration and
credentials are never included in either transfer.

## Setup and local verification

The dedicated identity is
`sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com`. The
[`terraform/`](terraform/) module defines its separate federation pool, exact
workflow trust restricted to a private repository, read-only inventory roles and
repository pull permissions.
The shared environment calls this module; the production environment calls its
Kubernetes submodule for list-only pod/node access. These resources must be
applied and verified before setting `RUNTIME_SECURITY_WIF_PROVIDER` to the
shared environment's `runtime_security_workload_identity_provider` output.
The workflow explicitly uses that same provider name as its OIDC audience.
No deployment identity or long-lived cloud key is needed.

The bootstrap principal needs permission to create the dedicated account,
custom roles and additive IAM bindings. The scanner's read-only roles do not
provide those permissions. Validate actual federation, cluster access and image
pulls after applying; mocked module tests establish the planned permission
shape, not live authorization. Network reachability and any VPC Service Controls
ingress rules require a separate check against the current perimeter.

The scan and report jobs run on ephemeral `ubuntu-latest` hosted runners, and PR
tests run there without OIDC. No job selects a self-hosted runner: cloud
credentials must not survive into a later job. Verify actual execution and OIDC
before declaring the workflow operational.

## Daily remediation issues

The daily schedule is **04:17 UTC**. A separate `report` job has repository
`issues: write` but no OIDC/cloud identity. The scan job keeps read-only cloud
permissions and no issue-write permission. Both require this private repository's
reviewed main branch and schedule/manual events; PR jobs cannot publish findings.
The whole scan/report run is serialized to avoid two runs reconciling tickets
out of order. The report job receives only its dependency's sanitized report bundle, with a
64 KiB encoded / 4 MiB decompressed limit; it cannot select another run's data.

The selected daily scope creates two recurring issues as needed, assigned to `hazcod`:

* customer image HIGH/CRITICAL findings;
* incomplete inventory, failed image pulls or missing/invalid scanner reports.

Tickets include immutable images, package/advisory/installed/fixed versions,
affected workload uses and a run link. At most 60 distinct finding rows and
100 coverage diagnostics are included; the private report transfer retains the full current results; optional archives
last three days. These counts describe package findings, not confirmed exploits.
Google-managed exclusions are separately counted and do not generate daily
vulnerability or pull-failure tickets. A separately reviewed full-runtime audit
can still report Google-distributed findings in its own rollup; that is not the
configured daily scope. Unresolved historical vendor findings are not declared fixed.

The reporter updates its marked evidence block in place, preserves maintainer
notes outside it, and reopens the same issue on recurrence. It never modifies
unmarked issues such as #166. Duplicate managed markers fail reconciliation.
Only a complete, internally consistent report set can close a resolved group's
ticket. Missing/failed scans keep existing vulnerability issues open. No raw
API/image configuration or arbitrary unknown report fields are copied to issues.
The issue writer independently refuses a public repository. API errors fail the
job without printing tokens or response bodies; ambiguous writes are not retried.

Preview existing sanitized reports without network access or GitHub credentials:

```sh
python3 tools/runtime-security/report_issues.py \
  --reports /private/path/reports \
  --run-url https://github.com/CraftedSignal/infrastructure/issues/166 \
  --evidence-label 'Local owner diagnostic, actual collection time here'
```

`--apply` explicitly reconciles the private issues using `GH_TOKEN`. Use the
actual Actions run link for a hosted scan, or label a local diagnostic accurately.
An Actions billing rejection before steps cannot execute the reporter either;
that admission failure remains tracked separately and must not be mistaken for
daily scan coverage.

The runner needs outbound HTTPS to GitHub/Google APIs/registries and the GKE DNS
endpoint, and enough disk for image layers. Workflow actions install pinned
gcloud/kubectl components and native Trivy. No runner is installed or registered
by this change.

```sh
python3 -m unittest discover -s tools/runtime-security -p 'test_*.py'
```

After the dedicated read-only identity and isolated GKE kubeconfig are configured,
run a real check with:

```sh
python3 tools/runtime-security/runtime_security.py --output /private/path/new-output
```

References: [Cloud Run runtime contract](https://docs.cloud.google.com/run/docs/container-contract),
[service/revision API](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services),
[job task API](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.jobs.executions.tasks),
[Service Usage state GET](https://docs.cloud.google.com/service-usage/docs/reference/rest/v1/services/get),
[API disabling and Cloud Run resources](https://docs.cloud.google.com/service-usage/docs/enable-disable),
[pinned auth cleanup](https://github.com/google-github-actions/auth/blob/7c6bc770dae815cd3e89ee6cdf493a5fab2cc093/src/post.ts),
[pinned gcloud setup](https://github.com/google-github-actions/setup-gcloud/blob/aa5489c8933f4cc7a4f7d45035b3b1440c9c10db/src/main.ts),
[pinned GKE kubeconfig creation](https://github.com/google-github-actions/get-gke-credentials/blob/3da1e46a907576cefaa90c484278bb5b259dd395/src/main.ts),
[Trivy images/platforms](https://trivy.dev/docs/latest/target/container_image/),
[Trivy databases](https://trivy.dev/docs/latest/configuration/db/).

The required bot pin follows the sole authoritative manifest,
`k8s/threat-bot/deployment.yaml`, and requires the canonical Artifact Registry
`.../threat-bot` repository. The retired `.../ti-bot` image repository is no longer
an allowed pin alias. Running the old image therefore reports a missing reviewed
pin until the cutover rollout completes; missing-image and digest-drift checks
remain enforced. Persisted namespace and workload names remain `ti-bot`.
