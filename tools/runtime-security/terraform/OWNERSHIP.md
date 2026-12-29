# Scanner IAM ownership and migration

The shared state owns the scanner account, federation pools/providers/trust,
shared image-repository readers, and shared-project inventory. The production
state owns the production inventory and cluster-connection roles/bindings,
through the same reusable [`project-iam`](project-iam/) module. Production's
existing provisioner owns IAM role lifecycle in its own project. No new role
administrator, deployment identity, impersonation, or perimeter permission is
required or granted.

Shared Terraform deliberately has no custom-role administration. Initial
creation and later permission changes to shared-project custom roles remain
reviewed bootstrap operations. A normal CI apply must fail on unprepared role
metadata rather than ignoring it or escalating itself.

## Existing installation handoff

Keep the current cloud objects and their principals. This source changes their
Terraform owners, not their role IDs or authorization boundaries. Import blocks
are at environment roots because Terraform forbids them in child modules.
Terraform 1.15.5 rejects an indexed instance in a `removed` block; the shared root
therefore moves its canonical shared instances to the reusable module, while
`removed` blocks with `destroy = false` detach the remaining production objects.
Do not replace these blocks with a narrowed legacy `for_each`: that would plan
cloud deletions.

1. Freeze the reviewed source and retain both private backend snapshots and plan
   JSON. Confirm there is one existing shared-state owner for every legacy object.
   The canonical shared project for these one-time `moved` blocks is
   `craftedsignal-shared`; another installation must review its own source
   addresses before applying this migration.
2. Prepare a reviewed shared-role metadata bootstrap using this source and the
   existing authorized bootstrap boundary. Its only intended cloud change is
   adding `run.services.get` to `projects/craftedsignal-shared/roles/runtimeArtifactInventory`.
   Preserve the same scanner member and role ID. The bootstrap must reconcile the
   existing shared state; do not introduce a second permanent role owner or grant
   IAM administration to CI. Do not retry the normal CI identity on this write.
3. Review the shared plan, then apply it through the controlled shared stage.
   The shared role and member must move without cloud changes. Exactly these four
   legacy production objects must be forgotten, never deleted or replaced:

   | Shared legacy address below `module.runtime_security_iam` | Production destination below `module.runtime_security_iam` |
   | --- | --- |
   | `google_project_iam_custom_role.inventory["craftedsignal-prod"]` | `google_project_iam_custom_role.inventory` |
   | `google_project_iam_member.inventory["craftedsignal-prod"]` | `google_project_iam_member.inventory` |
   | `google_project_iam_custom_role.cluster` | `google_project_iam_custom_role.cluster[0]` |
   | `google_project_iam_member.cluster` | `google_project_iam_member.cluster[0]` |

   Shared SA, WIF providers/pools, trust, image readers and existing output values
   must be unchanged. Retain the shared plan/apply and final state inventory
   privately. Keep the four detached objects queued for the next production stage;
   do not stop the migration between roots or declare it complete at this point.
4. Review the production plan and its four exact imports before applying. Both
   custom-role IDs remain `runtimeArtifactInventory` and `runtimeClusterConnect`.
   Both members remain the dedicated scanner account. The cluster member import
   includes the existing condition title `runtime-inventory-cluster`; all three
   condition fields must remain equal, including both project-ID and numeric
   project-name alternatives. The only intended cloud update is adding
   `run.services.get` to the production inventory role. Reject any role/member
   create, delete, replacement, principal change, condition change, or unrelated
   IAM mutation. Apply the reviewed production plan with its normal identity.
5. Verify the final private state inventories: shared owns its two shared
   inventory objects, production owns all four production objects, and no object
   has two owners or is left without its declared owner. Then run the normal
   runtime-security workflow and inspect its private report and delivered status.
   Offline permission/migration checks do not prove live authorization or scanning.

Keep the migration blocks until every managed installation has completed the
handoff. Never use `state rm`, `state mv`, ad hoc role edits, ignored permission
drift, or an alternate workflow identity as a substitute for reviewed plans.

## Canonical controlled dispatch

Use only Deploy Infrastructure with `environment=prod`, `action=apply`,
`deployment_scope=scanner-iam-handoff`, and the exact reviewed `expected_revision`.
The prepare step rejects schedules, plan-only requests, shared-only requests and
an absent/mismatched revision for this scope. Normal deployments retain the
existing generic prohibition on delete, forget and replacement.

The shared saved plan must pass the exact handoff checker before and immediately
at apply. It accepts exactly four reviewed forgets, two unchanged shared moves,
and no other cloud or state-ownership changes. Each apply captures fresh private
pre-write backend state in a runner-local file without overwriting an earlier
attempt. These disposable runner copies are not a durable archive; retain the
private backend versions/snapshots before dispatch as required above. No plan or
raw state is published as an artifact, output, or log.

Only after successful shared apply does the shared job pull fresh backend state
and validate its two shared owners and absence of production owners. It emits a
minimal receipt containing the source SHA, run ID, attempt, stage and private
state digest. Production requires the successful originating job and matching
same-run/source receipt, then validates the four exact imports both at plan and
saved-plan apply boundaries. This is an attestation from the trusted shared job;
production does not independently read the shared state and gains no shared
backend access. The workflow's `production-changes` concurrency remains in force.
After successful production apply it pulls fresh production state and verifies
all four final owners locally against the receipt context.

Any missing or stale receipt, partial import, unexpected no-op import, unrelated
state move, duplicate backup, or failed final-state check stops the run. A retry
at an uncertain stage requires inspecting both fresh states and preparing a new
reviewed recovery change, never replaying the old handoff. The migration scope
is deliberately unusable as a general exception to Terraform plan safety.

## Offline checks

The normal CI and scanner PR checks run the identity, project-IAM, and Kubernetes
permission suites. Project-IAM tests require the exact seven inventory reads,
exact two cluster reads, scanner-only members, and the unchanged cluster
condition. Shared tests require a shared-only project owner and no cluster grant.
Native scratch-state migration evidence must additionally inspect plan actions:
permission assertions alone cannot detect an unintended deletion or double owner.

The checker reads private `terraform show -json` files and never writes cloud or
state. Use fresh artifacts at each stage; a prior successful command is not
ownership evidence:

```sh
python3 tools/runtime-security/iam_handoff.py shared shared-plan.json
python3 tools/runtime-security/iam_handoff.py prod prod-plan.json shared-post-state.json
python3 tools/runtime-security/iam_handoff.py complete shared-post-state.json prod-post-state.json
```

A rejected retry or partial import requires inspecting both fresh states and
preparing a new reviewed recovery plan. Do not replay an old plan at uncertain
state. The checker accepts no unrelated managed-resource writes. Its production
check permits exact no-op imports of already-correct metadata or the single
reviewed permission addition; the observed six-read production role must produce
that addition in the live plan. Keep all input plans/state and detailed review
private. Passing a scratch fixture is not approval to apply a live plan.
