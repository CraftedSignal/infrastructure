# Emergency access

**Status: GCP emergency controls provisioned; the operator reports emergency
sign-in and alert delivery work, while GCP recovery remains unverified.** On
2026-11-15 the operator reported
creating the dedicated Cloud Identity Free account without a paid license,
enrolling one FIDO2 key, enabling
2-Step Verification, assigning directory Super Admin, and successfully testing a
fresh direct Admin-console sign-in. The operator also reported enabling Google
Cloud log sharing and explicitly deferred enrollment of a spare key. These are
operator attestations; this does not establish GCP recovery or alert delivery.
On 2026-11-16, full reviewed human Terraform applies provisioned the four
emergency organization roles, identity-specific perimeter rules, EU audit bucket,
organization sink, bucket metric and enabled email alert. The temporary human
bootstrap memberships were removed, and actual ADC checks confirmed metadata
reads remained available while custom-role and sink write permissions were absent.
`BREAKGLASS_USER_EMAILS` contains only the single dormant emergency account in the matching
GitHub and private shared inputs; the bootstrap expiry input is empty.

On 2026-11-30 the operator confirmed that emergency sign-in and alert delivery
work. This is an operator attestation; the confirmation did not identify the
event time, alert route or mailbox, or establish a failed-login test, a
login-only GCP audit event, or an independent GCP recovery action. A read-only
query of the dedicated audit bucket's `_AllLogs` view on that date returned no
entries, including with no time filter; the bucket metric returned no time
series for the preceding seven days. Other shared-project log views returned
entries. The sink was enabled, included children and had no exclusions; its
filter included the emergency principal and data-access audit logs, and its
writer had the two configured project logging roles. Investigate the missing
bucket evidence with the event time, source event, Google Cloud data-sharing
status and alert route; allow for Workspace and metric delivery latency. Do not
infer from the query alone that the reported alert failed or that delivery is
end-to-end verified.

The operator explicitly selected their own organization mailbox for alerts. This
mailbox depends on the same Google organization; it is not an independent
notification path during an organization-wide sign-in failure. Configuration
checks and the reported sign-in do not establish that GCP recovery works. Keep
the existing human Owner and organization recovery access
until the independent recovery drills below succeed. A clean Terraform plan does
not prove emergency access exists.

Routine infrastructure changes use GitHub Actions with the existing keyless
Terraform service accounts, separated for shared and production. The one human
emergency account stays dormant except for recovery and recorded drills. Its
sign-in must trigger a GCP alert, even when no Cloud API operation follows.
Planned human administration is documented in the
[production PAM procedure](human-production-access.md).
Emergency access must remain usable when PAM, GitHub Actions, the normal identity
provider or the operator's usual network is unavailable. It cannot recover a
Google-wide outage. The chosen model is one dedicated cloud-only human recovery
identity alongside the GitHub automation identities. Keep strong physical custody
and verified sign-in alerts; see
[Google's continuous-access guidance](https://docs.cloud.google.com/docs/security/best-practices-continuous-access-to-google-cloud).

## Provision and verify the identities first

An existing authorized Google Workspace/Cloud Identity Super Admin must create
one dedicated human account in the organization's directory. Use the lowercase
local part `breakglass` or `emergency`, optionally followed by `.name` or `-name`,
at `craftedsignal.io`. These names are validation guardrails; they do
not establish that an account exists or that it is independent of daily access.
Do not use aliases, groups, service accounts or daily operator identities.

For the account:

1. Assign directory **Super Admin**, using the Google Admin console. The GCP
   organization roles below cannot repair a directory or SSO lockout.
2. Place it in a dedicated emergency organizational unit, exempt it from the
   normal external SSO dependency and automatic joiner/mover/leaver suspension.
   Explicitly check the applicable login and recovery policies.
3. Enroll and test a FIDO2 hardware security key. A separately stored, enrolled
   spare key is recommended. On 2026-11-15 the operator explicitly deferred the
   spare: continue activation with the one enrolled key, record loss of that key
   as an unresolved recovery dependency, and do not claim redundant physical
   recovery. Store the long unique password and emergency key securely outside
   the production environment. When a spare is enrolled, store it separately.
   Recovery must not depend on the production cluster, GitHub, the usual SSO
   session or a single
   person's device. Keep the custody record outside this repository; never put
   passwords, seeds, recovery codes or security-key material in Terraform.
4. Enable **Google Cloud data sharing** in the Google Admin console for this
   organization's Workspace/Cloud Identity account. This supplies organization-level
   Login Audit entries to Cloud Logging. Successful and failed sign-ins use
   `login.googleapis.com`, methods `google.login.LoginService.loginSuccess` /
   `google.login.LoginService.loginFailure`, the account's exact `principalEmail`,
   and the `cloudaudit.googleapis.com/data_access` log. The sink and bucket metric
   below match that audit shape. GCP API activity logs alone cannot show a browser
   sign-in. See [sharing setup](https://docs.cloud.google.com/logging/docs/audit/configure-gsuite-audit-logs)
   and [Google's login event samples](https://docs.cloud.google.com/logging/docs/audit/gsuite-login-samples).
   Prefer an independently accessible notification destination. The operator's
   selected same-organization mailbox and its limitation are recorded above.
   Optional Google Admin alerts can provide an additional delivery path.
5. Use a fresh browser profile to verify a direct Google sign-in with the hardware
   key and access to the Admin console. Record the verified account addresses,
   custodians, storage locations, test date and alert evidence securely.

This repository does not create directory users, assign directory Super Admin,
enroll hardware keys or verify physical custody. Do not activate its inputs until
those prerequisites are complete.

## Terraform scope and activation

The shared root owns all emergency controls in `breakglass.tf`:

- Four direct organization recovery roles per verified human:
  `roles/resourcemanager.organizationAdmin`, `roles/iam.denyAdmin`,
  `roles/orgpolicy.policyAdmin` and `roles/accesscontextmanager.policyAdmin`.
  These are powerful standing roles that can restore access and escalate
  privileges. They are reserved for emergency accounts; no standing Owner or
  Editor is added by this configuration.
- Identity-specific VPC Service Controls ingress from any source network,
  limited to the existing shared/production projects and the eleven explicitly
  restricted services. This permits recovery during an operator-IP lockout.
  A separate sink-writer exception permits only Logging into the shared project.
- A dedicated `europe-west1` Cloud Logging bucket with 365-day retention and an
  organization sink including child resources. The filter selects emitted audit
  entries involving emergency actors, delegation or IAM membership changes.
- A bucket-scoped counter metric and email notification policy. This architecture
  covers organization-origin logs routed through the aggregate sink; project
  log-match alerts cannot provide that coverage. See
  [bucket-scoped metrics](https://docs.cloud.google.com/logging/docs/logs-based-metrics/bucket-lbm)
  and [log-based alert limitations](https://docs.cloud.google.com/logging/docs/alerting/monitoring-logs).
- A custom read-only organization observer role for the existing shared Terraform
  runner and the normal human operator, plus the runner's project-scoped
  configuration permissions required to refresh and manage monitoring resources.
  The human observer preserves metadata refresh after bootstrap cleanup. Neither
  observer membership adds organization writes or access to log contents. The
  runner receives no organization IAM write, deny-policy, organization-policy or
  sink-write permissions.

The bucket and emergency IAM memberships have Terraform `prevent_destroy`.
This prevents planned Terraform deletion, not deletion by an authorized person
outside Terraform. The bucket has locked 365-day retention. Rotate accounts by
keeping the account identity stable when rotating passwords and hardware keys.
Replacing the identity itself is a controlled maintenance change: first provision
and verify the replacement directory account without GCP grants, and confirm an
independent authorized administrator and GitHub recovery path remain available.
The exact-one guard prevents temporarily adding a second privileged emergency
account. Review a temporary lifecycle change for the old four memberships, switch
the canonical single-account input, then apply the full reviewed Terraform plan.
Preserve the bucket and monitoring, restore `prevent_destroy` in source, verify
the old memberships are absent, and repeat the login/recovery/delivery drill.
Emergency grants depend on creation of the alert policy, sink-writer grants and
perimeter configuration. This ordering avoids granting roles before those
resources exist; it does not prove IAM propagation or notification delivery.

Activation is an authorized-human bootstrap because the normal shared runner
does not manage organization IAM or organization sinks:

1. Coordinate a maintenance window with no concurrent shared Terraform apply.
   Verify the complete account prerequisites and a separate working alert email.
   Keep the prior source revision and private state backup accessible offline.
2. Set repository variable `BREAKGLASS_USER_EMAILS` to a JSON list containing the
   single verified address. Set `BREAKGLASS_ALERT_EMAIL` to the selected
   mailbox. The latter must not be an emergency account. A syntactically valid
   address is not proof of independence or delivery. Use the same values in the
   shared root's private local inputs; never commit them as `.tfvars`.
3. Review the exact GitHub source. Complete the source-declared human bootstrap
   below if the administrator lacks the required custom-role or sink permissions.
   Use an existing authorized human administrator
   with organization IAM policy management, IAM custom-role creation/management
   (for example Organization Role Administrator), organization Logging sink
   management, Access Context Manager policy management and the existing shared
   project/backend administration rights. Organization Administrator alone does
   not supply custom-role or sink creation permissions. Do not broaden the CI
   identity to make this bootstrap succeed.
4. Run a **full** refreshed shared plan with the canonical inputs and save it in
   protected temporary storage. Review the exact human principals, four recovery
   roles, custom observer permissions, eleven-service perimeter scope, EU bucket,
   sink writer permissions and alert destination. Apply that reviewed saved plan
   with the authorized human identity. Do not use broad IAM policy replacement,
   ad hoc grants or targeted applies to skip the review.
5. Run full refreshed shared and production plans from the same GitHub revision
   and canonical inputs; require detailed exit code zero for both. Verify the
   shared runner can refresh the new resources when automation is available.
   Changes to organization memberships, the organization custom role, sink or
   project IAM bootstrap bindings require another authorized-human Terraform
   maintenance apply. A CI permission error is not a reason to grant org admin.

Deployment and scheduled drift checks use the same fail-closed input helper.
An absent/malformed account list fails before planning. Explicit `[]` is valid
only for this inactive preparation; changing active inputs to `[]` is not a
deactivation mechanism because protected resources must not be destroyed.
Production does not consume these shared-only inputs.

## Authorized-human bootstrap and cleanup

The existing normal administrator must already be able to read and update the
organization IAM policy. Do not broaden GitHub's Terraform identity. In this
maintenance window the shared root can temporarily grant the normal
`human_operator_email` Organization Role Administrator and Logs Configuration
Writer, each with an absolute IAM expiry no later than one hour after plan
creation. A read-only Organization Role Viewer foundation is also declared for
the bootstrap phase. It survives write-role expiry so a partial custom-role
creation cannot strand Terraform refresh; all three memberships are removed
during cleanup. No separate state, ad hoc grants or targeted apply is needed.

1. Coordinate the shared Terraform window, obtain the verified alert destination,
   and keep the state backup available. Set `BREAKGLASS_BOOTSTRAP_EXPIRES_AT` in
   GitHub and `breakglass_bootstrap_expires_at` in private shared inputs to the
   same explicit `YYYY-MM-DDTHH:MM:SSZ` value, normally about 45 minutes ahead.
   Both apply and drift use the common validator. Empty is the normal default;
   malformed or more distant future values fail before planning/exporting.
2. For **initial** bootstrap, keep the canonical emergency account list `[]` and
   the selected alert address valid (or empty). Review a full saved shared plan:
   only the three exact organization
   memberships for the normal human should change. Apply that saved plan with the
   existing authorized human ADC. This step must not grant emergency access.
3. From the repository root, check actual ADC permissions, with
   `BREAKGLASS_ORG_ID` set to the canonical organization number:

   ```sh
   python3 .github/scripts/verify-breakglass-bootstrap.py \
     --org-id "$BREAKGLASS_ORG_ID" --phase bootstrap --timeout-seconds 600
   ```

   Require success before preparing activation. This checks the same unoverridden
   Application Default Credential used by the shared provider. It rejects
   credential overrides and effective gcloud impersonation (including saved
   configuration), without changing that configuration or printing tokens. An
   unreadable configuration fails closed. IAM propagation
   commonly takes minutes; a completed sleep is not permission evidence. A timeout
   or API error is a stop, not permission to skip a guard. See
   [IAM propagation](https://docs.cloud.google.com/iam/docs/access-change-propagation).
4. Complete activation with the verified account and alert inputs using the full
   reviewed plan above. The custom observer role waits for the bootstrap grants;
   its human membership precedes sink creation, preserving a metadata-read path
   if the write roles expire. Emergency memberships still wait for the audit
   policy, writer permissions and perimeter. Resource ordering does not prove
   permission propagation or actual alert delivery.
   During the initial 2026-11-16 activation, the perimeter API temporarily rejected
   the new organization Logging agent as invalid or non-existent. A fresh full
   reviewed plan succeeded several minutes later with the same exact writer
   identity. Confirm that the live Logging API and Terraform agree on that
   identity, preserve the pre-grant guard, and use a bounded retry; do not broaden
   the rule to all identities or treat repeated failure as successful activation.
5. If a partial apply outlives the window, preserve the existing account and alert
   inputs, advance the explicit expiry in both GitHub and private inputs, and
   review another **full** refreshed shared plan. Expired values intentionally
   remain plan-valid and do not cause clock-based resource deletion. The declared
   read-only foundation allows refresh and renewal. Never clear an active account
   list to repeat the initial stage; protected resources must not be destroyed.
6. Once the live configuration is verified, clear/delete the GitHub expiry
   variable and set the private expiry input to `""`. If manual drills are deferred,
   record them as unverified and keep existing daily recovery access; do not retain
   unused bootstrap permissions while waiting. Future fixes repeat this declared
   human maintenance window. Review and apply a
   full cleanup plan removing exactly the three bootstrap memberships. Preserve
   the normal human's custom metadata observer and all emergency/audit resources.
   Then run:

   ```sh
   python3 .github/scripts/verify-breakglass-bootstrap.py \
     --org-id "$BREAKGLASS_ORG_ID" --phase steady --timeout-seconds 600
   ```

   Require metadata reads to work and custom-role/sink create/update permissions
   to be absent. Finally require full refreshed shared and production plans with
   detailed exit code zero. Do not claim cleanup from expiry or source changes
   alone. Future organization-role/sink maintenance repeats this human procedure.

## Recovery drill and incident use

Before removing daily Owner or any existing organization recovery access, verify
the emergency identity in a fresh session, without relying on a normal SSO
session, PAM activation or a GitHub workflow. Test from a reviewed network outside
the usual operator access level. Confirm direct Admin console access, organization
IAM/policy visibility and an approved reversible administrative recovery action.
Record its audit event and verify that the EU bucket, counter metric and selected
mailbox all receive the expected evidence. Specifically verify that a fresh
successful sign-in reaches GCP and produces the notification without performing
a subsequent Cloud API action. Test a failed attempt too. Workspace log delivery
adds latency, followed by up to ten minutes of metric ingestion and notification
delivery. Do not treat the alert as immediate or verified before receiving it.
See [metric latency guidance](https://docs.cloud.google.com/logging/docs/logs-based-metrics/troubleshooting).
The alert uses a rolling 24-hour sum because delayed Workspace entries are placed
at their original event time; a ten-minute window can miss them. Activity during
that window is coalesced into one incident, so this is not a separate notification
for every sign-in. Entries delivered outside the supported window can still be
missed. If per-login notifications are required, use an arrival-based event
processor or Google Admin event alerts as well. See
[late-arriving metric entries](https://docs.cloud.google.com/logging/docs/logs-based-metrics#handling_of_late-arriving_and_future_log_entries).

The initial control-plane access is for repairing policy. If a blocked service,
disabled API, deny policy or service outage prevents recovery, use the tested
organization/directory recovery procedure; a VPC Service Controls identity
exception alone does not override IAM deny, SSO or organization policy. GKE
administration still requires recovering the appropriate project IAM/Kubernetes
access. The cluster's master authorized networks are an additional restriction:
the perimeter exception does not make `kubectl` reachable from a new IP. Use the
approved GKE API recovery path to restore an authorized management network when
needed, and reconcile that temporary change into Terraform. Include this path in
the drill. This change adds no admission-policy bypass or standing cluster role.

During an incident, record why emergency access is necessary, the custodian who
released credentials and the exact account used. Use the minimum recovery change,
preserve audit evidence, and restore normal PAM/automation. If GitHub is unavailable,
record any necessary live policy change securely and reconcile it into Terraform
as soon as GitHub returns. Never leave emergency grants outside the declared
source of truth. Review affected credentials, recover/rotate them if exposed,
verify both full plans are clean, and test that ordinary access works afterward.

Repeat the drill at least quarterly and after identity, SSO, organization policy,
perimeter or recovery-custody changes. Independent production automation recovery
must also succeed before the [Owner migration](human-production-access.md) can
finish. Private GitHub Actions run
[46668818020](https://github.com/CraftedSignal/infrastructure/actions/runs/46668818020)
completed shared and production plans and safety checks on 2026-12-01 without
applying changes. This does not demonstrate an independent approved production
apply or emergency GCP recovery.
