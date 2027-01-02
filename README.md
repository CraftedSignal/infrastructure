# CraftedSignal infrastructure

Terraform and Kubernetes configuration for CraftedSignal's production services on Google Cloud. Shared infrastructure provides Artifact Registry and workload federation; production runs the application, Temporal, and Threat Bot on GKE, with private Cloud SQL and supporting Cloud Run services.

This is an operational configuration for our environment. Review project IDs, domains, IAM, billing, resource sizing, and external module inputs before adapting it. Start with the [architecture diagrams and trust boundaries](docs/architecture.md), or browse the [deployment and operations guides](docs/README.md). For a reusable customer deployment module, see the separate [public Terraform package](https://github.com/CraftedSignal/terraform).

## Architecture

```mermaid
flowchart TB
    users[Customers and users] --> edge[HTTPS front doors and Cloud Armor]
    sources[Public threat sources] --> bot

    subgraph shared[Shared project]
        registry[Artifact Registry]
    end

    subgraph prod[Production project]
        edge --> app
        edge --> services[Cloud Run: error reporting and feed notifier]

        subgraph gke[GKE Autopilot]
            app[Application] --> temporal[Temporal]
            workers[Background workers] --> temporal
            bot[Threat Bot]
        end

        app --> sql[(Private Cloud SQL)]
        workers --> sql
        temporal --> sql
        bot --> disk[(Persistent Disk: SQLite)]
        bot --> vertex[Vertex AI: EU location]
    end

    registry -. image pulls .-> gke
    registry -. image pulls .-> services
    bot --> feed[Public threat feed]
```

This overview shows the configured service relationships. The HTTPS front doors
have separate backends; Cloud SQL holds the application and Temporal databases.
Protected main workflows use short-lived federation for deployment; Terraform
state and plans stay confidential. See the [architecture guide](docs/architecture.md)
for backup paths, data boundaries, and the deployment flow.

## Security boundary

Terraform state, plans, variable values, credentials, and operational evidence are confidential. Keep them in controlled private storage. Terraform's `sensitive` flag and GitHub masking do not make arbitrary logs or plan files safe to publish.

Deployments are designed to run from this repository on the trusted `main` ref after publication. Pull request checks receive no cloud credentials. GitHub and GCP restrict privileged jobs to the pinned repository identity, trusted events, and workflow; Terraform plans and diagnostics stay in runner-local files and are never published. Historical Actions logs, artifacts, Git objects, PR refs, and caches require separate review and cleanup before publication.

See [repository security](docs/repository-security.md), [security reporting](SECURITY.md), and the [GCP guardrails](terraform/environments/shared/SECURITY_GUARDRAILS.md). Source controls and passing checks do not establish compliance certification or complete EU data residency.

## Repository layout

| Path | Purpose |
| --- | --- |
| `terraform/environments/shared` | Shared projects, registry, workload federation, organization guardrails |
| `terraform/environments/prod` | Production infrastructure and module composition |
| `terraform/modules` | Local security, monitoring, networking, and service modules |
| `k8s/charts/craftedsignal` | Application Helm chart and production values |
| `k8s/temporal` | Temporal values; the optional UI is disabled |
| `k8s/threat-bot` | Authoritative Threat Bot manifests and reviewed image/release-record pair |
| `k8s/charts/craftedsignal/release-prod.json` | Reviewed production application image pin |
| `docs` | Maintained architecture, deployment, security, operations, and recovery guides |
| `scripts` | Repository checks, secret-scanning, and operational helper scripts |
| `tools` | Standalone KMS, runtime-security, and Threat Bot utilities |
| `.githooks` | Local Git hooks installed for this clone and its linked worktrees |
| `.github` | Read-only checks, deployment workflows, and security policy |

Only `shared` and `prod` are supported deployment environments.

## Local checks

Install Terraform, Ruby, Python 3, Helm, and actionlint. Use the versions pinned in the workflows for matching CI behavior.

```sh
ruby -I.github/tests -e 'Dir[".github/tests/*_test.rb"].sort.each { |f| require File.expand_path(f) }'
python3 -m unittest discover -s .github/tests -p '*_test.py'
python3 -m unittest discover -s .github/tests -p 'test_*.py'
actionlint -shellcheck=
terraform fmt -check -recursive terraform
python3 .github/scripts/test-prod-terraform.py
bash k8s/tests/eu-vertex.sh
bash k8s/tests/iap-oauth-deprecation.sh
```

For backend-free local validation, run `scripts/terraform-offline-check.sh shared` or `scripts/terraform-offline-check.sh prod`. Live Terraform operations normally run in the guarded GitHub workflow; local user credentials trigger the state-access alerts. The helper does not intercept direct `terraform` commands.

Terraform validation and mock tests require provider/module initialization. Run initialization without a backend for offline configuration review. Run authenticated live plans only through the guarded deployment workflow or an authorized private operator session. Never upload plan/state files or raw scanner findings as public artifacts.

Production mock tests run in a disposable copy of tracked files with Google credentials excluded and test-only ephemeral inputs. This works around Terraform mock-provider limitations; it does not exercise the real secret-reading module. CI separately validates the actual production configuration.

The production and shared roots commit provider versions and checksums for Linux CI and Apple Silicon. Review lockfile changes with dependency updates; CI refuses uncommitted provider selections.

CI validates production and shared Terraform with the backend disabled, checks the production chart and workflow syntax, and runs the regression suite. Repository and history scanners report counts only; they do not publish raw findings.

## Infrastructure releases

Successful pushes to `main` automatically publish a versioned source snapshot
after all CI validation jobs and required repository checks pass for that exact
commit. The first release is `v0.1.0`; later snapshots increment the highest
stable version's patch number and include generated GitHub release notes.
Pull requests and manual CI dispatches do not publish releases.

Publication is serialized. Rerunning CI for an already released commit does not
create another version. Superseded commits are skipped when `main` advances
before publication; the current main push supplies the next snapshot. A failed
publishing job can be retried from its original main-push
run. Releases contain the tracked source configuration; production deployment
and verification follow the separate operations and application release flows.

The publisher waits about five minutes for remaining required checks, then fails
without publishing if they are still incomplete. Source tags and releases use
`GITHUB_TOKEN`, so they do not trigger tag-push or release workflows; see
[GitHub's event-triggering rules](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs).

## Private operations

For GitHub Actions UI instructions for main-only Terraform plan/apply dispatches,
use the [Terraform operations guide](docs/terraform-operations.md).

Configure organization, billing, repository IDs, project IDs, and operator networks through private inputs. Examples in each environment are templates; secret values belong in Secret Manager or a controlled private variable store. Use short-lived identity federation and IAM authentication instead of service-account keys or long-lived database passwords wherever supported.

Create the state backend separately with public-access prevention, uniform bucket access, versioning, and least-privilege IAM. A backend prefix alone does not isolate environment state. Review IAM and logging destinations before use. Keep recovery backups and validate restore procedures before changing state, databases, persistent disks, or encryption keys.

Run Terraform from the GitHub Actions `Deploy Infrastructure` workflow on
`main`. A plan is read-only; an apply creates and applies a fresh saved plan in
that run, reconciling all Terraform-managed resources in the selected root. A
production apply reconciles the full shared root before the full production
root. Terraform is not transactional: provider failures can leave partial
resource changes, and separate roots cannot be applied atomically. Plan details
stay private to the runner, so dispatch apply only when you are authorized to
approve the resulting changes. See the [Terraform operations guide](docs/terraform-operations.md).

GitHub main and its reviewed repository variables are the infrastructure source
of truth. Use the same inputs for deployment and drift checks, including retained
registry readers, operator CIDRs and production master authorized networks. Full
refreshed shared and production plans are configured after apply attempts and
daily; detected drift fails the check and requires reconciliation through source.
These checks require working GitHub Actions billing and runners. The human-access
audit is separate and continues to fail while the [PAM migration](docs/human-production-access.md)
retains Owner.

[Emergency access](docs/breakglass-access.md) has provisioned controls and a
reported directory sign-in, but alert delivery and GCP recovery drills remain
unverified. Keep the existing recovery privileges until those drills succeed.
Shared deployment and drift checks must use the same reviewed emergency-account
inputs; the runbook describes bootstrap and verification. Routine infrastructure
changes use GitHub's existing keyless Terraform service accounts.

Cloud Armor priority migrations can temporarily exceed its advanced-rule quota
because the provider adds new priorities before deleting old ones. If that
happens, set repository variable `WAF_ENABLE_ENDPOINT_THROTTLES=false` and apply
the reviewed full production plan to remove the legacy endpoint throttles. Keep
global/reporting limits and WAF enforcement active. Then set the variable back
to `true`, apply the full plan to restore endpoint throttles after the WAF, and
require a fresh full plan with no changes. Never leave this migration switch off.

### Application releases

Change `k8s/charts/craftedsignal/release-prod.json` through review. The deployment workflow validates the committed immutable digest, scans it, creates a Binary Authorization attestation, and deploys that digest. A recovery dispatch must use main and the same committed pin.

### Temporal

Chart and runtime image pins are separate. Review schema changes before upgrading either. The optional `temporalio/ui` image is maintained for compatibility, but the UI remains disabled in production.

### Threat Bot

`deploy-threat-bot.yml` imports an attested stable release from
`ghcr.io/craftedsignal/threat-bot`, scans and mirrors it to Artifact Registry with
the identical digest, and proposes a reviewed manifest/record pair. It never
rebuilds application source. Deployment separately consumes that committed pair
from the sole authoritative `k8s/threat-bot/` directory. The legacy duplicate
manifests, private-source workflow and workflow-specific cloud trust are retired.
Public releases are automatic; production imports and deployments retain the
explicit `THREAT_BOT_RELEASE_ENABLED=true` gate and the recovery/admission checks
in the [release runbook](docs/threat-bot-release-runbook.md).

Threat Bot uses a retained Persistent Disk and scheduled snapshots. Follow the [durability and restore runbook](docs/threat-bot-data-durability.md) before changing its PVC.

## Controls and remaining migrations

The GCP baseline restricts resource locations, public storage and database access, external VM addresses, ingress, and retired services. Broader service allowlists begin in dry-run mode so dependencies can be verified before enforcement. Intended application front doors remain explicit exceptions behind reviewed load balancers and Cloud Armor.

Verify the live state as well as Terraform defaults. Binary Authorization audit mode is not blocking enforcement; backup success is not proof of recovery. Existing global log buckets, automatic secret replication, and external AI endpoints require separate residency migrations. Some GKE Autopilot settings have platform constraints; retain the node identity exception and its compensating controls in the private operator records. Deployed resource inventories, rotation procedures, and incident runbooks belong in that private operations boundary.

Security references: [Google enterprise foundations blueprint](https://docs.cloud.google.com/architecture/blueprints/security-foundations), [its Terraform reference implementation](https://github.com/terraform-google-modules/terraform-example-foundation), and [Prowler's GCP checks](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/gcp/services). Run live posture scans privately and distinguish findings, accepted exceptions, and checks that could not run.

## Preventing secret publication

For a local Gitleaks scan, run `gitleaks git --config .github/.gitleaks.toml .`.
The repository's Git hook and CI secret scan use TruffleHog.

Install the local guard before pushing from a new clone:

```bash
brew install trufflehog
scripts/install-git-hooks.sh
```

The installer preserves existing hooks and installs copies in Git metadata for
this clone and its linked worktrees. Run it again after pulling guard updates.
Every pushed branch or tag is checked before Git transfers objects. Existing
branches scan outgoing commits; new branches, unknown remote tips, and rewritten
history scan all history reachable from the pushed commit. Deletions remain
possible. Shallow clones must fetch their full history first.
The scan reads Git objects directly, covering merge-resolution contents, deleted
file versions, filenames, commit messages, and annotated-tag messages without
checking out files or following repository symlinks. Only the PGP or SSH
signature of a commit is left out: it is random text, and one that looks like a
key would block every later push, because its commit stays in the history.

The guard blocks confidential artifact paths (plans, state, variable values,
raw audit exports, internal operational records, and credential files), even
when they contain no detectable token. Opaque archives and objects over 64 MiB
fail closed, preventing skipped archive members or oversized objects from being
called clean; build generated archives outside Git. Example files such as `.env.example` and
`terraform.tfvars.example` remain allowed. It also blocks detected credentials, including unverified candidates and
secrets added and deleted within the outgoing history. Credential verification
and update checks are disabled; scanner output is captured privately, deleted
after the scan, and never printed. Missing tools, scanner errors, and partial-scan warnings block pushes.
To check a range manually, use `scripts/scan-secrets.sh HEAD BASE_COMMIT`; omit
the base to scan the full history of HEAD. Investigate findings locally, keeping
raw TruffleHog output out of issues, CI logs, and artifacts.

The `Secret Scan` workflow repeats full-history and archive checks on pull requests and main-branch pushes with networking disabled and publishes counts only. CI runs after publication; Git hooks can be bypassed or absent in other
clones. Enable GitHub secret-scanning push protection as an additional server
control. Secret detection does not identify every kind of confidential data;
the Claude disclosure review also covers documents, logs, artifacts, and runtime
data exposure.

Claude runs once for human-authored, same-repository, non-draft pull requests
labeled `claude-review`. Dependabot PRs use deterministic CI checks; they do not
receive the Claude credential. The separate review gate publishes only validated
file/line metadata and fixed risk categories. It never publishes model prose.

Deployment jobs are designed to run from this repository after its public branch
protections and cloud trust are in place. Optional authenticated Claude review
remains disabled for public repositories. Terraform plans, apply diagnostics,
and image-scan evidence stay in protected runner-local files, with status-only
summaries and cleanup. These controls do not sanitize old runs.

Publication also requires a separately reviewed history cleanup, credential
rotation, and removal of retained confidential Actions logs/artifacts and PR
copies. Do not change visibility based only on a clean HEAD scan. GitHub keeps
PR refs and cached copies outside writable branch history; follow its
[sensitive-data removal process](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Pull request creation is restricted to collaborators; report vulnerabilities privately through the process in [SECURITY.md](SECURITY.md).

Licensed under [AGPL-3.0](LICENSE).
