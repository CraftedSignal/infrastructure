# Terraform operations

Run live Terraform operations in the GitHub Actions UI; no local Terraform
credentials or terminal launcher are needed:

1. Open **Actions → Deploy Infrastructure → Run workflow**.
2. Select branch `main`.
3. Choose the environment (`shared` or `prod`) and action (`plan` or `apply`).
   The one-time `prepare-state-migration` and `migrate-state` actions are only
   for the controlled procedure in the [state migration runbook](terraform-state-migration.md).
4. Select **Run workflow** and follow the run in Actions.

A `plan` checks the complete Terraform root for the selected environment and is
read-only. An `apply` creates a fresh full plan and applies that exact saved plan
in the same protected run; it reconciles drift for all Terraform-managed
resources in that root, not just selected targets. A production dispatch runs
the full shared plan/apply before the full production plan/apply, and production
stops if shared fails. It does not wait for a separate approval after showing a
diff, so selecting `apply` is the operator's authorization to proceed. Plan
files, state, and provider diagnostics remain private to the runner and are
removed after the job; never publish them in logs, PRs, summaries, or artifacts.
Before apply, both roots inspect the saved plan privately and reject managed
resource deletions, replacements, forgetting resources, malformed plans, and
unknown action sequences. The check reports status only. It does not verify
that every allowed creation or update is intended; a full-root apply can still
reconcile unrelated drift. Investigate and resolve unexpected drift before
dispatching an apply, using an authorized private review procedure.
Normal plans, applies, and scheduled drift checks remain blocked until both
dedicated state backends have been migrated and their audit alerts verified.

Terraform is not transactional: a provider failure can occur after some
resources have already changed, and shared and production use separate state
roots. A successful apply reconciles the complete plan, but no workflow can
promise rollback-style atomicity across all resources or both environments.

## Dependabot

Dependabot updates continue through pull requests and the regular `CI`
workflow. Terraform formatting, initialization without a backend, validation,
and security-default tests run without production state or cloud credentials.
Dependabot does not plan or apply live infrastructure. Review and merge a
passing dependency PR, then use the GitHub Actions dispatch above for any
intentional live apply.

## Image digests and JSON records

Terraform does not refresh image digests automatically on every apply. The
committed immutable digest is the approved artifact identity; update it only as
part of a reviewed release or image upgrade. The `filesha256` used for the
Temporal post-renderer is a checksum of that script, so it remains stable until
the script itself changes. Provider lockfile hashes verify provider packages;
they are not deployment image pins.

Keep the tracked JSON files. They are small, machine-validated contracts with
separate consumers:

| File | Purpose |
| --- | --- |
| `k8s/charts/craftedsignal/release-prod.json` | Reviewed application version, source commit and immutable image digest; consumed by release validation and deployment. |
| `k8s/threat-bot/release-prod.json` | Threat Bot source/release and validation evidence paired with its deployment manifest. |
| `.github/repository-security.json` | Desired GitHub repository security policy consumed by the repository-security tool. |
| `tools/runtime-security/config.json` | Runtime inventory scope and image-pin sources consumed by the security scanner. |
| `tools/threat-bot-recovery/utility-record.json` | Recovery utility image, build and attestation provenance used by its runbook. |

These records are not Terraform-generated caches or a collection of hashes to
rotate. Removing them would weaken or break their respective validation and
deployment paths.
Local production plans also require an explicit private `authorized_networks` input. An explicit empty list removes all public control-plane IP clients; an omitted value is rejected. Use the reviewed current networks unless that access change is intended.
