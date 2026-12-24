# Repository security controls

## Trust boundary

Pull request creation is restricted to collaborators, while pull requests remain enabled for the maintained contribution and dependency-update workflow. This restriction does not prevent public forks. All source, historical commits, public Actions logs, and public artifacts must be treated as downloadable after publication.

Pull request validation has no cloud credentials, OIDC permission, write token, artifact downloads, or shared caches. Workflow and checkout tests run for every pull request without path filters. Version synchronization validates drift for humans and Dependabot using a read-only token; a maintainer reviews and commits the propagated change. Optional Claude analysis is limited to private, labeled, same-repository pull requests and uses the supplied read-only GitHub token instead of requesting a more privileged app token. It is disabled once the repository is public.

During the private cutover, the infrastructure, application, Threat Bot, KMS publisher and backup jobs restrict execution to the canonical repository name and immutable repository and owner IDs, private visibility, main ref and allowed events. GCP federation independently verifies repository identity, visibility and ref; individual service-account grants are restricted to their workflow. Existing engineering writers and installed apps are trusted to change workflows and initiate deployment; private main has no branch protection on the current GitHub plan, and the `production` environment is not an approval gate. Reassess these controls and migrate the visibility checks and cloud trust before making the repository public. Source configuration alone does not prove live cloud trust or scanner operation. Enable the runtime scanner missing-status alert only after observing a status sample; optional authenticated Claude review remains disabled.

External actions are pinned to full commit SHAs. The action policy includes direct dependencies and the pinned actions' current composite dependencies (Trivy setup/cache and Claude's Bun setup). A SHA prevents a tag from moving; it does not establish that the action's code or downloaded dependencies are safe. Review upstream changes before merging dependency updates. New actions must be added deliberately to the policy and tests.

## Auditing and applying settings

[The versioned policy](../.github/repository-security.json) and [controller](../.github/scripts/repository-security.py) use the documented GitHub REST API through an authenticated `gh` CLI. The default command is read-only:

```sh
python3 .github/scripts/repository-security.py audit
python3 .github/scripts/repository-security.py audit --public
```

The first checks repository and Actions defaults. The second also checks staged public-only settings. An unavailable control or a mismatch produces a nonzero exit code; unavailable does not mean enabled.

The controller resolves the replacement repository using its immutable numeric ID and checks the organization ID and approved staging/final names before every API operation. Repository API calls use the numeric ID, so an old repository at the final name cannot be changed by mistake. If resolution or identity checks fail, the controller stops.

An authorized repository admin can apply the baseline and inspect the subsequent verification:

```sh
python3 .github/scripts/repository-security.py apply-baseline
```

The controller never changes visibility, retrieves secret values, rewrites history, purchases a product, revokes an app, or removes unrelated rulesets. It patches only drifting repository fields and leaves organization-managed settings to organization administrators. Applying a policy is not transactional; inspect the returned error and run the audit after any interrupted application.

## Staged publication controls

As of 2026-11-14 the repository remains private on an organization Free plan. GitHub's API rejects private branch protections/rulesets under this plan. The action allowlist is inherited from the organization; the repository API rejects attempts to narrow it. The controller audits the existing inherited organization list. A separate narrower `workflow_actions` list limits this repository's direct action dependencies through regression tests; changing the organization list must be coordinated in its GitHub configuration repository. Organization-level Actions and Dependabot secret grants were checked on 2026-11-30; rerun the publication audit immediately before any transition.

The public ruleset was staged before publication and has been active on `main` since 2026-12-03. It requires a pull request, resolved review conversations, current `repository-checks`, `secret-scan`, `Manifest and workflow validation`, `Terraform validation (prod)` and `Terraform validation (shared)` successes from GitHub Actions, and no force pushes or branch deletion. Its only bypass actor is the organization owner role, and it disables auto-merge. A pull request needs one approving review from a code owner (the engineering team); GitHub does not count authors approving their own pull requests, and new commits dismiss earlier approvals. Latest-push approval is not required, so the approver may also have pushed the final commit. The owner cannot approve their own pull requests and would otherwise depend on the one other code owner, so since 2026-12-07 the owner may merge without that review; GitHub records each such merge as a bypass in the repository's rule insights. This is one independent reviewer for every other contributor, not two-person control of every change. Bots must open reviewed pull requests; do not grant them, or any other user, team, role or app, a protection bypass.

The owner bypass does not remove the floor. A classic branch protection rule on `main`, enforced for administrators too, still requires a pull request, the five checks above and resolved conversations, and blocks force pushes and branch deletion. A review requesting changes from a reviewer with write access also blocks the merge, for the owner too, until that reviewer approves or the review is dismissed. The rule deliberately requires no approvals or code-owner review: GitHub enforces both layers, so a review requirement there also binds the owner and makes the ruleset bypass ineffective, as it did until 2026-12-07. The controller does not manage or audit the classic rule; verify it by hand after changing branch settings.

After the complete disclosure review and execution freeze have passed,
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

Publish remains the default so importing an image cannot silently deploy it. Deploy does not check out application source, build an image, resolve a mutable tag, or depend on a newly published image. A rollback requires a reviewed paired manifest/record change and a schema-compatible database. GitHub Actions PR creation and approval permissions remain disabled. Both operations are designed to run here after the public trust and branch protections are verified.

After the exact current `main` commit passes all required source checks, CI queues
the full production infrastructure apply and the committed Threat Bot deployment.
The dispatches bind the tested revision; a raced or stale main revision fails
before cloud authentication. The CI release job has `actions: write` for these
dispatches and receives no cloud identity or secret inputs. Production workflows
share a queue and retain saved-plan safety, image verification and rollout checks.
Deployments do not require environment reviewers or private plan fingerprints.


## Public repository deployment

Deployment runs from this repository after publication, once reviewed main-branch protection, GitHub settings and the new GCP identity conditions have been installed and verified. The current live cloud trust still targets the old private repository; changing source files does not change it. Freeze and drain the old execution path before cutover, and retain recovery access while updating the cloud trust. Test each workflow and identity against the actual repository ID, workflow and event before enabling it. Keep unrelated repositories' federation conditions unchanged.

Terraform state and saved plans can contain confidential data even when Terraform labels values sensitive. Planning, initialization, apply and drift diagnostics are redirected to mode-0600 runner-local files. Public plan summaries contain only counts of approved resource types and actions; unknown types are grouped, and identifiers and values are omitted. No full plan or output is posted in a PR or artifact, and temporary files are removed after the job. For detailed inspection, use an independently authorized private local Terraform session with the same reviewed configuration and inputs. Never enable debug output, publish Terraform plans or provider diagnostics, or paste them into public issues.

The KMS image workflow builds and scans an immutable image with its dedicated registry-writer identity. A maintainer reviews its digest in a pull request; after merge the production Terraform workflow reconciles the Cloud Run job. It cannot push a pin directly to main. Runtime security reports are designed for a private Cloud Storage archive and the public workflow remains disabled until end-to-end verification. Optional authenticated review remains disabled.

Review and remove historical Actions logs/artifacts and sensitive PR copies before any visibility transition. Previously private logs become public when a repository is public. New guards do not sanitize existing runs, artifacts, clones, or GitHub-retained refs.

## Cutover order

1. While still private, prepare and verify the public identities using the
   [identity cutover runbook](public-identity-cutover.md), retain an independent
   recovery path, review the single-commit source and every retained PR
   ref, keep the existing deployment workflow disabled, freeze repository-defined
   workflows, drain and review runs, remove retained private logs/artifacts, and
   run the publication audit. GitHub-managed Dependabot jobs remain schedulable;
   recheck immediately before and after the visibility change.
2. Confirm this repository's ID, owner, `main` commit and privacy immediately
   before the visibility change. Do not publish until the disclosure and
   credential reviews pass.
3. Immediately after the authorized publication and before enabling workflows,
   run `post-publication-github-audit` as described below.
   Install and audit the staged public controls described above. Re-enable
   credential-free checks and verify their actual results on the current main
   commit. Preserve the organization's enforced Dependabot configuration.
4. Install reviewed deployment inputs only after those controls are verified.
   Confirm the prepared public deployment and runtime-scanner federation
   identities against the actual public repository, unrelated repositories retain
   their private-only trust and the old private identity can no longer deploy.
   Never publish a plan or its diagnostics.
5. Enable and test the direct Terraform and runtime-security workflows against
   the actual public repository. Check the private report archive and observe a
   genuine scanner status point; only then set `RUNTIME_SECURITY_MONITORING_ACTIVE`
   to `true`, apply shared Terraform, and verify the missing-status alert and its
   notification channel. Confirm failure alerts and operational ownership.

## Publication freeze and retained copies

Before changing visibility, an operator must freeze repository workflows and cancel and drain queued, waiting, and running jobs, subject only to the explicit exception below. Check these conditions again after draining: event payloads capture visibility when the event was created, so an old private-event run can survive the transition. A literal private condition does not re-read live visibility. Secrets may remain in GitHub; review every applicable repository, environment, and organization grant and all credentialed workflow triggers before publication. Secrets remain available to authorized workflows and trusted repository writers. Independently verify that private federation cannot authorize a public-repository event, while preserving the separately authorized recovery path.

One explicitly accepted exception is available for GitHub run `46638290725`,
which GitHub reports queued with zero jobs but refuses to cancel or delete. For
either publication audit, `--allow-known-stuck-run` accepts only that exact
run, its original commit and event, and zero jobs; all other runs still fail the
audit. The report lists the accepted risk. The run may later start and expose
pre-authentication operational information or use captured non-GCP credentials;
the cloud identity denial does not cancel it. Do not interpret this exception as
proof that the run is harmless. Omit the option after GitHub removes the run.

Then inventory and purge the retained confidential Actions logs/artifacts and sensitive PR refs through the appropriate GitHub process, and verify that no active run can recreate them. Re-run the history/archive scan after approved credential rotation and history cleanup. The visibility change is a separate authorized operation after these gates. New raw image-scan reports are never uploaded, even while private; they are deleted from protected runner-local temporary storage on success or failure.

Infrastructure, application, and Threat Bot workflows share the non-canceling `production-changes` concurrency group so Terraform and application rollouts cannot mutate the same production resources concurrently. Keep this single serialization boundary for all production changes in this repository.


`python3 .github/scripts/repository-security.py publication-github-audit` is a read-only pre-transition gate for the GitHub portion of that sequence. It requires the repository to remain private, repository workflows to be disabled, zero retained workflow runs and artifacts (unless the documented run exception is explicitly selected), and complete secret-list metadata responses. An unavailable or incomplete response fails the gate. It does not produce a reviewable inventory, retrieve secret values, or determine whether the grants are appropriate: review repository and organization secret scopes, trusted writers, and installed apps separately. The command never cancels, deletes, disables, removes credentials, or changes visibility itself. GitHub-managed `dynamic/dependabot/dependabot-updates` and `dynamic/dependabot/update-graph` cannot be frozen with the workflow API; they may remain active while every repository-defined workflow is frozen. The audit repeats its run, workflow, and visibility checks, but it is a point-in-time observation: GitHub can schedule a new run immediately afterward. Immediately after an authorized visibility transition and before enabling workflows, run `python3 .github/scripts/repository-security.py post-publication-github-audit`. It performs the same read-only freeze checks but requires public visibility at both observations. Drain and review any new runs before enabling deployment. Neither check is an atomic freeze. A passing GitHub report does not verify credential safety, cloud federation, credential rotation, Git history cleanup, GitHub-retained PR refs, public branch protection, or app installation scope; those are separate mandatory release evidence.
