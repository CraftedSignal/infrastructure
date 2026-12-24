# Human production access migration

Use this procedure when migrating an installation to time-limited human access.
The current rollout is **stage 1**, with the existing Owner explicitly tracked
using `human_owner_migration_adopt = true`. Private GitHub Actions run
[47073898352](https://github.com/CraftedSignal/infrastructure/actions/runs/47073898352)
successfully performed a separately authenticated, approved production apply on
2026-12-03. The overall run failed the separate standing-human-access audit, as
expected while Owner remains. Independent automation recovery after a disruption
and the other recovery drills below remain unverified. Keep Owner until those
checks succeed; a clean Terraform plan does not close the least-privilege finding.

During stage 1 every deployment and drift run used to end red on that audit, so
a red run no longer told anyone that something new was wrong. The drift job now
reports the one membership that Terraform tracks, the operator's unconditional
Owner, as a warning on the run. Any other direct human Owner, Editor, Admin or
Writer membership still fails it, and so does the same Owner once the committed
default is `false`. The warning is the open finding: it stays until stage 2.

Dedicated [emergency access](breakglass-access.md) has provisioned controls, and
the operator reported on 2026-11-30 that emergency sign-in and alert delivery
work. The GCP audit path, failed-login delivery and independent GCP recovery
drills remain unverified. Complete those drills and confirm the current identity
and key custody before removing existing recovery privileges. PAM availability
alone is not an independent breakglass path.

The final committed default must become `human_owner_migration_adopt = false`. Applying
that default to a state that never adopted Owner does **not** remove the live
Owner. Complete both stages below, in order, before declaring the finding closed.

## Access model

Set `HUMAN_OPERATOR_EMAIL` through a private local environment when following
this procedure. Deployment reads the same value from the GitHub repository
secret of that name into the sensitive Terraform input `human_operator_email`.
Billing administration, billing alerts and Gmail delegation use separate
`BILLING_ADMINISTRATOR_EMAIL`, `BILLING_ALERT_EMAIL` and
`GMAIL_DELEGATED_SUBJECT` secrets. Do not commit their values in tfvars or logs.

`human_access.tf` gives `${HUMAN_OPERATOR_EMAIL}` project-scoped daily service
viewer roles. It grants no standing secret payload, service-account impersonation,
IAM administration, or deployment rights. Seven separate PAM entitlements cover
IAM/PAM recovery, GKE, Cloud SQL, networking, Cloud Run, Secret Manager and KMS.
Request only the duty needed. Every grant requires a written incident/change
justification and expires within 3,600 seconds.

The explicit single-operator choice is activation without a separate approval.
There is no fictitious approver or self-approval workflow. Add independent approval
when a real second operator is available. Notifications go to the operator.
PAM supports predefined service administration roles; legacy Owner/Editor/Viewer
are unsupported. Creating entitlements alone never revokes existing IAM access.
See [Google's entitlement constraints](https://docs.cloud.google.com/iam/docs/pam-create-entitlements).

IAM recovery grants Project IAM Admin and PAM Admin. These can create persistent
access during a grant, so expiry is **not** a guarantee that all actions taken
during the grant are undone. Cloud Run plus Service Account User can also run
code under production service identities; Secret Manager Admin includes payload
access. Audit these activations and reconcile IAM and Terraform afterward.

## Bootstrap and recovery prerequisites

1. Use the existing authorized administrator for the first migration. At project
   scope it needs `roles/privilegedaccessmanager.admin`,
   `roles/resourcemanager.projectIamAdmin`, and permission to enable APIs
   (`serviceusage.services.enable`, for example through Service Usage Admin).
   A service-account runner also needs its existing state/backend and provider
   permissions; PAM permissions alone do not make it a production Terraform runner.
   This configuration permanently grants PAM Admin only to the existing
   `sa-terraform-prod` production automation identity, at production project scope,
   so routine Terraform can reconcile entitlements after human Owner is removed.
   Its existing separately managed project-policy permissions are still required.
2. Enable `privilegedaccessmanager.googleapis.com` through the Terraform resource
   below. If the API or service-agent binding already exists under a different
   Terraform address, move/import its ownership rather than creating two owners.
3. Bootstrap the **organization-level** PAM identity with the documented
   **Set up PAM** console flow while selecting the production project. Its
   identity is `service-org-ORG_NUMBER@gcp-sa-pam.iam.gserviceaccount.com`, never
   a project-number identity. Review any proposed IAM change before accepting it:
   the managed service-agent role belongs on `craftedsignal-prod` only, not on the
   organization/folder/shared project. If setup grants it first, import that
   exact binding below. Terraform derives ORG_NUMBER from the project's `org_id`.
   See [Google's setup prerequisites](https://docs.cloud.google.com/iam/docs/pam-permissions-and-setup).
   Alternatively, an authorized organization administrator can create the correct
   service identity using the currently installed/documented beta CLI:

   ```sh
   gcloud beta services identity create \
     --service=privilegedaccessmanager.googleapis.com --organization=ORG_NUMBER
   ```

   This is a one-time organization service-identity bootstrap, not a grant of
   organization-wide IAM administration. Terraform still owns its project role.
   Confirm the returned identity matches the expected organization identity.
   [CLI reference](https://docs.cloud.google.com/sdk/gcloud/reference/beta/services/identity/create).
4. Inspect applicable deny policies, VPC Service Controls and organization policy.
   PAM's organization identity must be allowed to change the production policy.
   Confirm its onboarding status, API activation and IAM propagation before use.
5. Verify a separately authenticated production Terraform automation recovery
   path can read state and change production IAM without relying on the human's
   Owner role. Record the principal, successful read-only IAM/state checks, the
   tested approved apply procedure and who controls its GitHub recovery access.
   Keep the existing Owner until this is demonstrated. Also record a real
   organization administrator recovery procedure for PAM service outages; this
   change creates no new standing human organization permissions.

The existing organization administrator, organization-policy, Access Context
Manager and tag-administration grants are separate standing privileges. This
project migration does not remove them. Review those and domain-wide project/
billing creation privileges before claiming organization-wide least privilege.

## Stage 1: import and preserve existing Owner; establish PAM

The manual commands below are a controlled migration or emergency procedure,
not the routine deployment path. Running them under a human account will
access production state as that user and fire the state-access alert; coordinate
and record the incident or change, and do not disable the alert. For ordinary
plans and applies use the [Terraform operations guide](terraform-operations.md).

Run from `terraform/environments/prod` using the real production backend and the
same reviewed private variable inputs used by the deployment workflow. Obtain
the normal state lock; do not run in parallel with GitHub applies. First back up
state securely (`terraform state pull > PRIVATE_BACKUP_PATH`; state is sensitive).
Never commit state, saved plans or private inputs.

```sh
terraform init -input=false
terraform import -var='human_owner_migration_adopt=true' \
  'google_project_iam_member.human_owner_migration[0]' \
  "craftedsignal-prod roles/owner user:${HUMAN_OPERATOR_EMAIL}"
```

Import any pre-existing API and service-agent grant **only when not already in
this state** (replace ORG_NUMBER with the verified organization number):

```sh
terraform import -var='human_owner_migration_adopt=true' \
  google_project_service.human_pam \
  'craftedsignal-prod/privilegedaccessmanager.googleapis.com'
terraform import -var='human_owner_migration_adopt=true' \
  google_project_iam_member.human_pam_service_agent \
  'craftedsignal-prod roles/privilegedaccessmanager.serviceAgent serviceAccount:service-org-ORG_NUMBER@gcp-sa-pam.iam.gserviceaccount.com'
terraform plan -var='human_owner_migration_adopt=true' -out=human-access-adopt.tfplan
terraform show human-access-adopt.tfplan
terraform apply human-access-adopt.tfplan
```

The reviewed stage-1 plan must retain the imported Owner unchanged, create the
viewer memberships and entitlements, and contain no unrelated destructive
changes. An API/service-agent targeted bootstrap plan is acceptable only for
initial onboarding; the final review must use a full production plan. Do not run
the normal default-false deployment workflow between the import and completion
of the recovery checks: its plan would remove the imported Owner.

As `${HUMAN_OPERATOR_EMAIL}`, request `production-iam-recovery` from PAM with
an incident/change justification and a duration of at most one hour. Confirm the
grant is ACTIVE and that its generated, expiring project IAM bindings match the
intended roles. Request a non-IAM duty too, verify activation, then revoke or let
it expire and verify its permissions are removed after propagation. Standing
Owner masks effective access differences during this drill, so the independent
automation recovery check remains mandatory. Save grant IDs and audit evidence.
Requesting grants needs no standing PAM admin role.

## Stage 2: remove imported Owner through Terraform

Only after the preceding evidence has been reviewed, use the verified automation
identity (or an active, tested recovery session) to create the final full plan:

```sh
terraform state show 'google_project_iam_member.human_owner_migration[0]'
terraform plan -var='human_owner_migration_adopt=false' -out=human-access-remove-owner.tfplan
terraform show human-access-remove-owner.tfplan
terraform apply human-access-remove-owner.tfplan
```

Verify the reviewed plan destroys exactly the imported human Owner membership
among human-access resources and retains every PAM entitlement, prerequisite and
daily viewer grant. Do not use `terraform state rm` or raw IAM removal commands:
those would skip the managed transition. Remove any temporary
`TF_VAR_human_owner_migration_adopt=true` / tfvars overrides. The final config is
the committed default `false`, the migration resource absent from state, and all
PAM/viewer resources present. Keep this counted resource for an explicit future
import-based remediation if someone reintroduces Owner.

After propagation, use the human identity for a fresh grant request and permitted
administrative operation, then verify expiry/revocation. Verify daily reading
still works. If a drill fails, stop and use the recorded automation/organization
recovery path; do not declare migration complete or leave an unexplained role
grant. Any emergency restoration of Owner must itself be adopted and removed
through the same Terraform transition.

## Reconciliation and closure evidence

```sh
terraform plan -detailed-exitcode -input=false
gcloud projects get-iam-policy craftedsignal-prod --format=json \
  | python3 ../../../scripts/check-human-prod-access.py
```

Require exit zero from both commands after expected grants expire. The drift
job adds `--stage-one-config terraform/environments/prod/human_access.tf`: while
the default of `human_owner_migration_adopt` committed in that file is `true`,
the operator's unconditional Owner alone gives exit status 3 instead of 1, which
the job shows as a warning. That status never closes the finding. The policy
check is intentionally separate: additive IAM member resources stop tracking a
removed membership and cannot detect its later out-of-band reintroduction. Run
the read-only gate alongside scheduled production drift checks. It fails closed
on malformed input and detects direct human/group/domain/public Owner, Editor,
Admin or Writer bindings, including conditioned bindings. It never changes IAM.
It does not prove the absence of other administrative roles, inherited access,
group membership, service-account impersonation or custom-role escalation;
review those paths with the IAM inventory before closing the broader audit.
Retain the clean plan, before/after policy snapshots, ACTIVE and expired grant
evidence, and independent recovery evidence with the change record.

Do not add authoritative whole-policy bindings for PAM-managed role grants.
PAM's condition bindings must survive ordinary Terraform applies; see
[Google's PAM overview](https://docs.cloud.google.com/iam/docs/pam-overview) and
[provider entitlement schema](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/privileged_access_manager_entitlement).
