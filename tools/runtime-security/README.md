# Runtime artifact security

This is a read-only daily check of the production GKE cluster and Cloud Run
services/jobs in `craftedsignal-prod` and `craftedsignal-shared`, region
`europe-west1`. It does not build, execute, publish or deploy scanned images.
It has no automatic remediation or external messaging integration. Detailed reports
are archived in a private Cloud Storage bucket; public Actions expose only status.

The workflow is **not operational until dedicated authentication, network
access and a real successful inventory/scan have been verified**. It never falls
back to a deployment service account. The public workflow remains disabled until its cloud identity, private archive and
actual execution are verified.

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
  A reconciling service or serving revision is re-read within one bounded
  settling allowance shared by the scan. Service polling requires
  `run.services.get` in addition to `run.services.list`; serving revisions
  require `run.revisions.get`. A denied read or an exhausted allowance still
  fails coverage. These permissions belong to the dedicated inventory custom
  role in the two configured projects; no deployment or general viewer role is
  needed.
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
  pins. Missing required app/Threat Bot/notifier/Temporal artifacts, drift or untracked
  first-party repositories fail. An image is first-party when its registry
  belongs to a scanned project (the `cloud_run` projects in `config.json`), in
  any Artifact Registry location or legacy Container Registry host.
  First-party pins currently describe single
  platform manifests; a future index/child-manifest mismatch needs explicit
  verification rather than silently accepting a different digest.
  The private Temporal server pin reads the approved release tag and digest
  from `server.image` in `k8s/temporal/values-base.yaml`; its frontend, history,
  matching and worker uses remain vulnerability scan targets.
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
limits credential retention if abrupt loss or SIGKILL prevents cleanup. Selected
reports are compressed and uploaded directly to the private runtime-security
bucket; they are never passed through Actions job outputs, artifacts or issues.
The scanner can create objects but cannot read, list, overwrite or delete them.
Objects become eligible for lifecycle deletion after 30 days. A missing, oversized or failed archive fails the run.
Failure before an inventory exists may leave no report, and the run still fails.

## Setup and local verification

The dedicated identity is
`sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com`. The
[`terraform/`](terraform/) module defines its separate federation pool, exact
workflow trust restricted to the reviewed public repository, read-only inventory roles and
repository pull permissions.
The shared environment calls the identity module and owns only its shared-project
inventory role. The production environment calls the reusable `project-iam`
submodule for its own inventory and cluster-connection roles, and the Kubernetes
submodule for list-only pod/node access. Production's existing Terraform
provisioner already has project-local custom-role lifecycle permissions; shared
Terraform does not gain production role administration. See
[`terraform/OWNERSHIP.md`](terraform/OWNERSHIP.md) before migrating existing state.
These resources must be applied and verified before setting `RUNTIME_SECURITY_WIF_PROVIDER` to the
shared environment's `runtime_security_workload_identity_provider` output.
The workflow explicitly uses that same provider name as its OIDC audience.
No deployment identity or long-lived cloud key is needed.

The bootstrap principal needs permission to create the dedicated account,
custom roles and additive IAM bindings. The scanner's read-only roles do not
provide those permissions. Validate actual federation, cluster access and image
pulls after applying; mocked module tests establish the planned permission
shape, not live authorization. Network reachability and any VPC Service Controls
ingress rules require a separate check against the current perimeter.

The scan job runs on an ephemeral `ubuntu-latest` hosted runner, and PR
tests run there without OIDC. No job selects a self-hosted runner: cloud
credentials must not survive into a later job. Verify actual execution and OIDC
before declaring the workflow operational.

## Daily findings and operator review

Scans are scheduled at **04:17 and 16:17 UTC**. Every run writes one status
entry to Cloud Logging in the shared project: `status`, `reason`, `run_id` and
`run_attempt`. `scan_status.py` builds it. `reason` lists the distinct fixed
diagnostic codes of the run (the scanner's issue codes, plus
`high_critical_vulnerabilities`, `private_archive_failed`, `scan_not_run`,
`scan_failed_without_summary` and `scan_failed_unclassified`). It never holds an
image, a resource, a finding or a count; anything that is not a fixed code is
sent as `unrecognized_issue`. A failed scan or archive fails the Actions run, and
Cloud Monitoring sends one alert per failed run that shows the reason, the
Actions run and the private report object. The public Actions log still shows
only pass or fail.
A separate missing-status alert detects a scanner that stops reporting for 23
hours, including failures before cloud authentication; it is enabled only after
a real scanner status point and notification delivery are verified. If status
publication fails, the run fails and the missing-status alert is the fallback. The private bucket retains the bounded sanitized report packet for 30
days, subject to its IAM policy and lifecycle. Access it only from an authorized
private environment. Public Actions logs, job outputs, artifacts and issues must
not contain findings or deployed inventory. The legacy issue-reconciliation
utility is available for separately reviewed private, offline use; this workflow
does not invoke it. The workflow must remain disabled until its end-to-end
federation, archive upload and private report access have been verified. After
the first real status metric arrives, set `RUNTIME_SECURITY_MONITORING_ACTIVE`
to `true` and apply shared Terraform; then verify the missing-status policy is
enabled and sends to the intended channel. The absence policy cannot detect a
missing initial sample, so verify that first sample explicitly.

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

The operator recovery utility is pinned through its reviewed record,
`tools/threat-bot-recovery/utility-record.json`. It runs in maintenance Jobs and
in `ti-bot-keeper`, which an administrator installs by hand, so the pin is not
required: its absence passes, the reviewed digest passes, and any other digest of
that repository reports drift. Another
first-party image started by hand still reports a missing reviewed pin; give it
a reviewed record and a pin here before running it across a scheduled scan.

A deploy leaves a Cloud Run service reconciling for a minute or two, and the
public site is deployed after every publication. A service or serving revision
that is reconciling when the scan reads it is read again every 10 seconds
until Cloud Run has settled it. All such waits of one scan share 5 minutes. A
rollout that has not finished by then reports `cloud_run_reconciling`, so a
stuck deploy is still found. Jobs, executions and tasks are not waited for.

A merged pin runs only after the deploy that follows the merge. Until then the
workload still runs the image the pin named before, which was reviewed as
well. For 30 minutes after the commit that changed a pin, the scan accepts that
replaced image next to the new one; the time comes from the commit, and an
unrelated edit of the pin's file does not restart it. After 30 minutes the
replaced image reports drift, so a rollout that did not finish is still found.
The scan reads this from the last 20 commits of its checkout. Without history,
or when an earlier revision of the pin cannot be read, there is no grace.

One first-party image has no Git pin by design. The public feed site is rebuilt
and deployed by the protected site workflow of the feed repository on every
publication, and Terraform leaves that image to the workflow, so each scan sees
a new digest. `workflow_releases` in `config.json` records this: the
repository, the one Cloud Run service that may run it, and the workflow that
owns its releases. The image passes the pin check only as a revision of that
service; the same image in a pod, a job or another service reports a missing
reviewed pin, and so does any other repository of that registry. The scan does
not verify which workflow run produced the served digest. Its vulnerability
scan is unchanged. A malformed declaration, one outside the scanned projects,
or one for a repository that also has a pin fails the scan with
`invalid_first_party_policy`.
