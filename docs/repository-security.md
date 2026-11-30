# Repository security controls

## Trust boundary

Pull request creation is restricted to collaborators, while pull requests remain enabled for the maintained contribution and dependency-update workflow. This restriction does not prevent public forks. All source, historical commits, public Actions logs, and public artifacts must be treated as downloadable after publication.

Pull request validation has no cloud credentials, OIDC permission, write token, artifact downloads, or shared caches. Workflow and checkout tests run for every pull request without path filters. Version synchronization validates drift for humans and Dependabot using a read-only token; a maintainer reviews and commits the propagated change. Optional Claude analysis is limited to private, labeled, same-repository pull requests and uses the supplied read-only GitHub token instead of requesting a more privileged app token. It is disabled once the repository is public.

Every credentialed job requires `github.event.repository.private == true` at job level, before checkout or authentication. Public repositories skip infrastructure planning, image publication, deployment, KMS operations, and authenticated Claude analysis/review. Authenticated deployment workflows additionally run only from `refs/heads/main`, check out the triggering commit, and use short-lived Google federation. The cloud trust must independently enforce the exact repository and main-ref subject. Merely adding a GitHub environment changes the default OIDC subject and can break or broaden that boundary. The existing `production` environment is not a security approval gate for these jobs.

External actions are pinned to full commit SHAs. The action policy includes direct dependencies and the pinned actions' current composite dependencies (Trivy setup/cache and Claude's Bun setup). A SHA prevents a tag from moving; it does not establish that the action's code or downloaded dependencies are safe. Review upstream changes before merging dependency updates. New actions must be added deliberately to the policy and tests.

## Auditing and applying settings

[The versioned policy](../.github/repository-security.json) and [controller](../.github/scripts/repository-security.py) use the documented GitHub REST API through an authenticated `gh` CLI. The default command is read-only:

```sh
python3 .github/scripts/repository-security.py audit
python3 .github/scripts/repository-security.py audit --public
```

The first checks repository and Actions defaults. The second also checks staged public-only settings. An unavailable control or a mismatch produces a nonzero exit code; unavailable does not mean enabled.

An authorized repository admin can apply the baseline and inspect the subsequent verification:

```sh
python3 .github/scripts/repository-security.py apply-baseline
```

The controller never changes visibility, retrieves secret values, rewrites history, purchases a product, revokes an app, or removes unrelated rulesets. It patches only drifting repository fields and leaves organization-managed settings to organization administrators. Applying a policy is not transactional; inspect the returned error and run the audit after any interrupted application.

## Staged publication controls

As of 2026-11-14 the repository remains private on an organization Free plan. GitHub's API rejects private branch protections/rulesets under this plan. The action allowlist is inherited from the organization; the repository API rejects attempts to narrow it. The controller audits the existing inherited organization list. A separate narrower `workflow_actions` list limits this repository's direct action dependencies through regression tests; changing the organization list must be coordinated in its GitHub configuration repository. Organization-level permission and secret access could not be fully audited with the available token scope.

The public ruleset is staged, not applied. It requires a pull request, resolved review conversations, current `repository-checks`, `secret-scan`, `Manifest and workflow validation`, `Terraform validation (prod)` and `Terraform validation (shared)` successes from GitHub Actions, and no force pushes or branch deletion. It has no bypass actors and disables auto-merge. Every pull request needs one approving review from a code owner (the engineering team); GitHub does not count authors approving their own pull requests, and new commits dismiss earlier approvals. Latest-push approval is not required, so the approver may also have pushed the final commit. This is one independent reviewer, not full two-person control of every change. Bots must open reviewed pull requests; do not grant them protection bypass merely to preserve direct pushes.

After the complete disclosure review, controller migration and freeze have passed,
coordinate the visibility transition and application of public controls. This
tool does not perform publication. Because this plan cannot enable rulesets while
private, run the staged command immediately after the repository becomes public:

```sh
python3 .github/scripts/repository-security.py apply-staged-public-controls
python3 .github/scripts/repository-security.py audit --public
```

The staged command refuses private or unknown visibility, requires `main`, and
installs the same blocking ruleset before CI has finished. Required checks and
reviews still block merges; re-enable the credential-free workflows, dispatch
them on the current main commit and verify all required checks succeed. It also
sets fork workflow approval, public secret scanning and push protection, and
private vulnerability reporting. The transition is not atomic: limit who can
change the repository, monitor the visibility-to-ruleset interval and check every
command result. A failed partial application must be investigated and retried.
The staged command does not establish that history, credentials or execution are
safe to publish, and must not be used as a substitute for those gates.

The existing `apply-public-controls` command remains available once all five
required checks have succeeded on the current main commit from GitHub Actions.
Both commands leave unrelated rulesets intact and refuse private repositories;
neither changes visibility or enables paid Advanced Security on a private repo.

Do not treat the staged policy as an active protection or publish before the release audit is complete. With the current Free private plan there is no protected private staging state; an operator must explicitly resolve that limitation before any visibility transition. Reverify trusted bot PR creation and merge behavior during that coordinated transition. The pull-request access policy and GitHub App permissions are independent controls.

## Ongoing maintenance

Review collaborator/team access, app installation scope, repository and organization secrets, OIDC conditions, and Actions policy after membership or release-system changes. App access granted to all organization repositories remains a broad trust grant even if workflow token permissions are read-only. Check the repository's effective rules and audit log after policy changes.

Before public release, complete the entire history and artifact review and rotate any credential that has ever been exposed. Secret scanning cannot prove that history is clean or undo a disclosure. Keep detailed findings, deployed resource inventories, rotation runbooks, and raw production evidence in a private destination. The former operator records have been archived privately; public source must not recreate them. Never upload raw secret-scan output or Terraform plans as public artifacts.

Official references: [pull request access](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/disabling-pull-requests), [repository settings API](https://docs.github.com/en/rest/repos/repos), [Actions permissions API](https://docs.github.com/en/rest/actions/permissions), [rulesets API](https://docs.github.com/en/rest/repos/rules), and [security hardening for Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions).

## Threat Bot release flow

The canonical Threat Bot workflow retains the explicit `THREAT_BOT_RELEASE_ENABLED`
variable gate. Enable it only after source publication, hosted checks and actual
repository/cloud controls are verified. `k8s/threat-bot/` is the sole authoritative
manifest directory and runtime scanner source. The legacy private-source
workflow, pin helper, duplicate manifests and workflow-specific federation grants
have been retired. Persisted `ti-bot` Kubernetes, storage and service-account
identities remain unchanged. Canonical deployment rejects historical bootstrap
records before authentication and requires an actual reviewed GHCR import pair
with an unchanged upstream digest. Incident fixes belong in canonical public
source and follow the same release/import/deploy process.

The Threat Bot workflow has two deliberate operations; neither can push repository commits or bypass reviews.

1. Dispatch `action=publish` on `main` with a stable released `vMAJOR.MINOR.PATCH` version. An unprivileged job proves release-tag main ancestry, verifies GitHub provenance for the release record and exact GHCR image against the canonical release workflow, source SHA and `refs/heads/main`, validates production configuration offline, and scans the digest. The scoped publisher verifies sealed metadata before cloud authentication, scans and mirrors the complete image to Artifact Registry with `--all --preserve-digests`, requires the identical upstream digest, and prepares a nonsecret `threat-bot-release-proposal` artifact. Infrastructure never rebuilds application source or deploys from this operation.
2. Review the paired proposal and submit both `k8s/threat-bot/deployment.yaml` and `k8s/threat-bot/release-prod.json` through the normal maintainer pull request. Confirm the source, attested upstream release, infrastructure validation identity, configuration hash, identical GHCR/Artifact Registry digest and unchanged live identities. Deployment never consumes this artifact directly.
3. After review and merge, dispatch `action=deploy` on `main` with version empty. Deployment validates the committed tuple before authentication, scans the immutable image again, creates the existing KMS-backed Binary Authorization attestation, and applies only ConfigMap, Deployment, PVC and ServiceAccount. Namespace, StorageClass, RBAC and network/resource boundaries remain operator-owned. Nonempty version overrides are rejected before authentication.

The publisher uses the dedicated Artifact Registry writer identity `sa-ti-publish`, with no Terraform state or federation administration permissions. Canonical source checkout is secretless and must be publicly readable. The GHCR package must separately be made public after its first push (private by default) and tested anonymously; no cross-repository private-package grant is assumed. Artifact attestations need public source on Free/Pro/Team or GitHub Enterprise Cloud for private/internal source. Private staging is a publication gate, never a reason to restore a private checkout credential. See the [Threat Bot handoff runbook](threat-bot-release-runbook.md) for source publication gates, exact provenance and recovery procedures.

Publish remains the default so importing an image cannot silently deploy it. Deploy does not check out application source, build an image, resolve a mutable tag, or depend on a newly published image. A rollback requires a reviewed paired manifest/record change and a schema-compatible database. GitHub Actions PR creation and approval permissions remain disabled. Both operations are disabled once this infrastructure repository is public and must move to the private execution boundary described below.


## Private execution is a publication prerequisite

A public source repository is not a private deployment console. Before publication, move privileged workflows and every repository secret to a private execution repository or controller. Remove this repository from selected organization-secret grants and from unnecessary app installation scopes. The private controller must consume a reviewed immutable source commit, independently restrict cloud federation to its private repository identity and trusted ref, and keep Terraform state and plan access private. Private repository visibility must also be enforced in the cloud federation condition; a workflow `if` alone does not prevent an older run from being retried or a future workflow from changing.

The source repository's literal visibility guards are a fail-closed stop during migration, not a completed controller migration. No new execution repository is created by this change. Retaining production secrets in the future public repository is not an accepted alternative.

Terraform state and saved plans can contain confidential data even when Terraform labels values sensitive. Planning and apply diagnostics are redirected to mode-0600 runner-local files, summaries contain statuses only, no plan or output is posted in a PR or artifact, and temporary plans/logs are removed after the job. Inspect detailed diagnostics through an appropriately private execution process; do not re-enable stdout, environment dumps, `terraform show`, or `terraform output` to debug a public run.

Review and remove historical Actions logs/artifacts and sensitive PR copies before any visibility transition. Previously private logs become public when a repository is public. New guards do not sanitize existing runs, artifacts, clones, or GitHub-retained refs. Publication remains blocked while historical credentials, their rotation, retained copies, or the private execution migration are unresolved.

## Controller migration acceptance criteria

The private controller is still to be built and verified. Its migration must
cover infrastructure plan/apply and drift checks, application and Threat Bot
release paths, KMS cleanup, Cloud SQL backup checks, and runtime-security jobs.
Move authenticated review separately if it remains useful. Credential-free PR
checks stay in the source repository. A private controller needs a working runner
and billing arrangement of its own; public source checks do not establish that
private jobs can run.

The controller's workflow revision and the infrastructure source revision are
different identities. Verify the exact reviewed source commit and required checks
before granting cloud credentials, then check out that immutable source commit.
Do not substitute the controller's `github.sha` for the source SHA: current
release records, Threat Bot provenance, KMS image labels, and checks use that
value to bind artifacts to infrastructure source. Validate every such reference
and every cross-repository trigger during migration. A public source commit must
not be able to select or change the privileged controller workflow itself.

Update both GitHub and GCP trust: repository and owner IDs, private visibility,
trusted refs, workflow-specific federation bindings, and VPC Service Controls
principals must identify the new execution boundary. Preserve least privilege
and all required inputs in private storage. Maintain one serialization boundary
for all production mutations; same-named GitHub concurrency groups in separate
repositories do not coordinate. The migration must exercise application and
Threat Bot release validation, shared/prod planning, backup checks, monitoring,
and emergency recovery with retained private evidence before the source-side
execution path is removed. Do not declare a successful migration from a copied
workflow or a syntax check alone.

## Publication freeze and retained copies

Before changing visibility, an operator must freeze all privileged workflows, cancel and drain **all** queued, waiting, and running jobs, and remove repository/environment secrets, selected organization-secret grants, and the public source repository's cloud federation grants. Check these conditions again after draining: event payloads capture visibility when the event was created, so an old private-event run must never survive the transition. A literal private condition does not re-read live visibility.

Then inventory and purge the retained confidential Actions logs/artifacts and sensitive PR refs through the appropriate GitHub process, and verify that no active run can recreate them. Re-run the history/archive scan after approved credential rotation and history cleanup. The visibility change is a separate authorized operation after these gates. New raw image-scan reports are never uploaded, even while private; they are deleted from protected runner-local temporary storage on success or failure.

Infrastructure, application, and Threat Bot workflows share the non-canceling `production-changes` concurrency group so Terraform and application rollouts cannot mutate the same production resources concurrently. A private controller migration must preserve that single serialization boundary; GitHub concurrency groups do not coordinate independent repositories.


`python3 .github/scripts/repository-security.py publication-github-audit` is a read-only pre-transition gate for the GitHub portion of that sequence. It requires the repository to remain private, privileged workflows to be disabled, zero retained workflow runs and artifacts (which also proves old jobs are drained), and no repository/environment/Dependabot credentials or applicable organization credential grants. An unavailable organization permission fails the gate. The two GCP organization values used only as public identity/provider identifiers are not bearer credentials; their cloud grants must still be removed independently. The command never cancels, deletes, disables, removes credentials, or changes visibility itself. A passing GitHub report does not verify cloud federation, credential rotation, Git history cleanup, GitHub-retained PR refs, or app installation scope; those are separate mandatory release evidence.
