# Infrastructure public identity cutover (unactivated)

The repository stays private. This change only prepares an optional transition;
it does not approve publication, change visibility, create identities or prove a
live deployment. Existing private identity pools and credentials remain in place.

## Identity inventory

| Workflow | Shared service account | Production service account | Public pool |
| --- | --- | --- | --- |
| deploy-infra | sa-terraform-shared | sa-terraform-prod | github-public-actions |
| deploy-app | sa-app-image-deploy | sa-app-deploy-prod | github-public-actions |
| deploy-threat-bot | sa-ti-publish | sa-deploy-prod | github-public-actions |
| deploy-kms-version-cleanup | sa-kms-publish | — | github-public-actions |
| cloudsql-backup-check | — | sa-cloudsql-backup-checker | github-public-actions |
| runtime-security | sa-runtime-security | — | runtime-security-public |

The pools/providers are separate from private trust. The public pools restrict
the immutable owner and repository IDs, repository visibility, main ref, exact
workflow and allowed events. IAM impersonation and VPC Service Controls use
workflow-specific principal sets; they do not depend on the OIDC subject format.
The scanner remains in its own pool and uses its existing dedicated service
account. Public credentialed jobs require all three repository variables
`PUBLIC_IDENTITY_PREPARED`, `PUBLIC_IDENTITY_ENABLED`, and
`PUBLIC_INFRA_EXECUTION_ENABLED` to be `true`. Keep execution disabled until
the logging audit and the identity and branch controls below are verified.
The existing private jobs, private providers and PR checks keep their restrictions.

## Separate, reviewed cutover

1. Review public repository history, all refs, Actions logs and artifacts,
   credentials, branch protection, ruleset availability, PR and fork controls,
   workflow log disclosure, and incident/rollback ownership. None is established
   by this change. Security review automation restricted to private PRs needs a
   reviewed public substitute before publication. Public Actions also reveal
   whether scheduled backup-freshness and runtime-security jobs passed or failed;
   these status signals require an explicit disclosure decision. Public execution
   stays disabled until action and script success/failure logging are reviewed,
   including third-party auth, GKE, scanner, Docker build/push and their logs.
2. In a separate reviewed infrastructure change while private, set the persistent repository variable `PUBLIC_IDENTITY_PREPARED=true`,
   leaving `PUBLIC_IDENTITY_ENABLED` unset. The workflow passes the same
   preparation value to both Terraform roots and the scheduled drift checks. Review complete private shared and prod plans
   for only intended disabled pools, IAM grants and narrowly scoped perimeter
   changes before approving them through existing controls. The normal workflow
   plans whole roots. If private GitHub Actions cannot run, an authorized operator
   may instead prepare and apply the complete roots locally using the exact main
   revision, matching deployment inputs, state locking and the same plan safety
   checks. Independently review each fresh saved plan before applying it. Direct
   human state access triggers the state-access alert; record the authorized
   operation and verify the resulting resources. This is a bootstrap path, not
   a replacement for the GitHub deployment workflow. Do not publish plans,
   state or diagnostics.
3. In a separately reviewed change, set the persistent repository variable
   `PUBLIC_IDENTITY_ENABLED=true` and apply the resulting shared plan while the
   repository remains private. Their visibility condition must still deny all
   private tokens. Keep the existing private pools and their grants. Review and
   apply full plans through the existing guarded process, with an independent
   recovery path available. Confirm that GitHub and Google accept the exact
   workflow/event/visibility claims once public; mocks cannot prove that.
4. Freeze and drain the existing private execution path, remove retained runs
   and artifacts, review the credentials available to trusted workflows, and
   run `python3 .github/scripts/repository-security.py publication-github-audit`.
   Preserve an independently authorized recovery path. Credentials may remain in
   GitHub; the audit checks metadata completeness but does not produce a
   reviewable inventory or verify grants or values.
   If accepting the documented risk of the known stuck run, pass
   `--allow-known-stuck-run` to both publication audits; this is not evidence
   that the run cannot start later.
5. Only after explicit publication approval, make the repository public. Before
   enabling jobs, run the read-only
   `python3 .github/scripts/repository-security.py post-publication-github-audit`
   to recheck the freeze with public visibility. This is a point-in-time check,
   not proof that branch protection or cloud federation works. Install and audit
   staged branch controls, then run `python3 .github/scripts/configure-review-environments.py --apply`
   to configure and verify the two independent review environments. Prepare only
   reviewed deployment inputs. Set
   repository secret `GCP_PUBLIC_WORKLOAD_IDENTITY_PROVIDER` to the infrastructure
   provider ID and repository variable `RUNTIME_SECURITY_PUBLIC_WIF_PROVIDER` to
   the scanner provider ID; verify they match the prepared resources. Keep
   `PUBLIC_INFRA_EXECUTION_ENABLED=false`. Then use a narrowly scoped, reviewed
   negative/positive OIDC test to
   confirm canonical workflow claims, denial of pull requests/forks/wrong refs,
   public audience binding and VPC-SC behavior. Do not print or retain tokens.
   Verify branch protections and secrets/variables remain effective after the
   visibility change. The exact test harness and cloud-side evidence still need
   independent review; this repository does not yet supply it.
6. After the logging audit and those checks, enable the public workflow variable
   only after those checks succeed. Verify
   each workflow, including scanner and backup monitoring, using non-mutating
   checks before any deployment; coordinate the existing approved-plan process.
   Monitor failures and security alerts. Do not infer access from local mocks.

To stop public execution, unset the workflow variable and set `PUBLIC_IDENTITY_ENABLED=false` and disable the public
providers through an approved path. Retain the disabled pools and grants until
an independently reviewed cleanup; the normal Terraform safety guard rejects
resource deletion. Preserve an authorized private/break-glass operator path,
since private GitHub tokens cannot work after visibility becomes public.
