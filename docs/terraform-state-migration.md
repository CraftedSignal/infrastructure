# Terraform state isolation and access alerts

As of 2026-11-30, shared and production state have been copied to their dedicated
buckets. The original `craftedsignal-tfstate` bucket retains recovery copies.
The production identity's legacy grants and the shared identity's project-wide
`roles/storage.admin` grant have been removed. The GitHub deployment cutover is
still pending; the original deployment workflow is frozen while the replacement
repository remains private. This runbook records the completed migration sequence
and applies to any equivalent future migration only after its prerequisites are
reverified. The historical migration dispatch options are disabled in the
current workflow; a future migration requires a separately reviewed procedure.

## Resulting access and alerts

| Bucket | Backend | Expected identity |
| --- | --- | --- |
| `craftedsignal-tfstate-shared-671785339580` | Shared project, `shared` prefix | `sa-terraform-shared` |
| `craftedsignal-tfstate-prod-589210153874` | Production project, `prod` prefix | `sa-terraform-prod` |
| `craftedsignal-tfstate` | Retained legacy recovery copies | Neither Terraform identity |

The shared project creates a locked `terraform-state-audit` Logging bucket with
365-day retention. Its project sink captures shared-project events. An
organization-level sink, administered separately from both Terraform identities,
must route child-project Data Access, state-bucket IAM changes, project Storage
IAM changes, and Logging/Monitoring/API-disable configuration events into that
bucket. The shared project's alerts then cover both projects, including
production even if the production Terraform identity changes its local sink or
alert policies. `STATE_AUDIT_ORG_SINK_WRITER_IDENTITY` supplies the sink's
writer identity; the workflow checks the sink definition before migration.

The shared project sends the two state alerts to the configured billing alert
email. The production project's local state alerts and Cloud SQL backup alerts
go to its configured Slack channel and production incident email:

- **Unexpected Terraform state bucket access** fires for Data Access by a
  principal other than the exact Terraform service account expected for that
  bucket, except `storage.buckets.get` metadata lookups. Those lookups remain in
  the audit sink; unexpected object reads, writes, listing and other Data Access
  operations still alert. The old bucket stops allowing either Terraform
  identity as each state root migrates.
- **Terraform state bucket or Storage Admin security changed** fires for bucket
  creation/configuration/deletion and IAM-policy changes, and project IAM
  changes to any `roles/storage.*` grant, including Cloud Storage XML API `storage.setIamPermissions` events, the legacy production state roles, or
  the shared Terraform identity. Expected Terraform changes also notify.

Cloud Storage `DATA_READ` and `DATA_WRITE` audit logs must be enabled directly on
both the shared and production projects, with no exemptions. The workflow
checks each project's policy before deployment; without those logs, the state
access alerts cannot work. Data Access logging can add Logging volume/cost and
records principal and object metadata; review the projects' logging costs and
retention requirements before enabling it.

## Before starting

1. Schedule a migration window and do not run Terraform applies concurrently.
   Back up the current state through the approved confidential process. State,
   plans, and diagnostic output must not enter GitHub artifacts, PRs, or public
   logs.
2. In **IAM & Admin → Audit Logs** for both shared and production projects,
   enable Cloud Storage **Data Read** and **Data Write** audit logs without
   exempted principals. Save each policy and verify them through the deployment
   workflow's preflight.

Do not grant either Terraform identity access to the new buckets before both
the state-access alert and independent organization sink are active. Do not
continue if any audit preflight fails.

## Historical staged GitHub Actions procedure

The following records the procedure used at the time; these dispatch actions
are no longer available. The workflow at the time
uses the existing shared identity for the shared root and the dedicated
production identity for the production root. Migration actions are guarded and
must be run in this order:

1. **Install monitoring first:** choose environment `shared` and action
   `prepare-state-migration` while `STATE_BUCKET_AUDIT_PREPARED` is unset/false.
   This applies the full shared root against the legacy backend, retaining its
   current IAM policy while installing the audit sink/alerts. The shared
   bucket-scoped admin grant stays disabled in this first run.
2. **Create and verify the independent sink:** create the two empty state
   buckets with the exact names above, `europe-west1` location, uniform
   bucket-level access, public access prevention, and object versioning. The
   shared bucket belongs to the shared project; the production bucket belongs
   to the production project. Do not copy state or grant either Terraform
   identity access yet.

   Using a separately administered organization identity, grant the shared
   workflow read-only access to the sink. It can verify the sink definition but
   cannot change the sink or read log entries:

   ```sh
   gcloud iam roles create terraformStateAuditSinkObserver \
     --organization="${ORG_ID}" \
     --title="Terraform state audit sink observer" \
     --description="Read the organization state audit sink configuration only" \
     --permissions=logging.sinks.get,logging.sinks.list \
     --stage=GA
   gcloud organizations add-iam-policy-binding "${ORG_ID}" \
     --member="serviceAccount:sa-terraform-shared@${SHARED_PROJECT_ID}.iam.gserviceaccount.com" \
     --role="organizations/${ORG_ID}/roles/terraformStateAuditSinkObserver"
   ```

   Still using the organization identity, obtain the filter produced by the
   shared Terraform root and create the child-project sink:

   ```sh
   FILTER="$(terraform -chdir=terraform/environments/shared output -raw state_audit_organization_sink_filter)"
   gcloud logging sinks create terraform-state-audit-org \
     "logging.googleapis.com/projects/${SHARED_PROJECT_ID}/locations/europe-west1/buckets/terraform-state-audit" \
     --organization="${ORG_ID}" --include-children --log-filter="${FILTER}"
   WRITER_IDENTITY="$(gcloud logging sinks describe terraform-state-audit-org \
     --organization="${ORG_ID}" --format='value(writerIdentity)')"
   ```

   Set the repository variable `STATE_AUDIT_ORG_SINK_WRITER_IDENTITY` to the
   exact `WRITER_IDENTITY`. Run a shared plan and authorized apply; Terraform
   grants that identity only `roles/logging.bucketWriter` in the shared project
   and adds the matching VPC-SC Logging write ingress. Then trigger a
   non-Terraform object-list operation against an empty state bucket and make a
   harmless temporary bucket-label change. Confirm the shared unexpected-access and
   security-change alerts arrive and the organization sink contains both
   projects' events. Only then set
   `STATE_BUCKET_AUDIT_ORG_SINK_VERIFIED=true`.
3. **Verify access and permission alerts:** do not inspect or copy state data.
   Grant `roles/storage.admin` **on the production bucket only** to
   `sa-terraform-prod@<production-project>.iam.gserviceaccount.com`; this
   bootstrap grant is covered by the organization sink. Verify the alert, then
   set `STATE_BUCKET_PERMISSION_ALERT_VERIFIED=true`. Run `prepare-state-migration`
   for `shared` and, only after confirming the unexpected-access email, set
   `STATE_BUCKET_AUDIT_PREPARED=true`. The production root later reconciles the
   bucket-level membership. Never grant the shared identity a production-bucket
   role.
4. **Migrate shared state:** choose environment `shared` and action
   `migrate-state`. The workflow copies the `shared` workspace/state to the new
   shared bucket, confirms the destination is non-empty, then detaches the four
   old legacy-bucket IAM resource addresses from Terraform state without
   changing the legacy bucket policy. After a successful run, set
   `SHARED_STATE_BACKEND_MIGRATED=true`.
5. **Migrate production state:** choose environment `prod` and action
   `migrate-state`. The shared prerequisite is checked first; the production job
   then migrates the `prod` state using the production identity. After a
   successful run, set `PROD_STATE_BACKEND_MIGRATED=true`.
6. **Remove old prefix grants:** run a normal `plan` for `shared`, then an
   authorized `apply` if the run succeeds. With both migration markers true,
   this stage removes the production prefix grants and custom roles from the
   legacy bucket while retaining the shared project's Storage Admin grant. The
   audit alert intentionally reports bucket permission changes.
7. **Remove project-wide access:** set
   `REMOVE_SHARED_PROJECT_STORAGE_ADMIN=true`, run a shared `plan`, and then an
   authorized `apply`. This removes the shared identity's project-level
   `roles/storage.admin`; its bucket-level grant on the new shared state bucket
   remains, so the shared backend continues to work. The workflow rejects this
   setting until both state migrations are marked complete.
8. Run normal shared and production plans and confirm they complete against the
   new backends. Scheduled drift checks resume only after the audit-prepared and
   both migration markers are set.

The migration and audit markers above are private **repository variables**, not secrets. Set each
only after verifying its corresponding stage. Do not set migration markers to
unblock a failed or incomplete job. The audit alert may take several minutes to
arrive; investigate missing notifications before continuing.

## Failure handling and retention

If a migration job fails or its completion is ambiguous, stop and inspect the
source and destination backend states using the approved confidential recovery
procedure. Do not rerun `migrate-state` blindly, mark a migration complete, or
run ordinary plans/applies until the state owner has confirmed the authoritative
copy. The original bucket and its object versions are retained as a recovery
copy; do not delete it as part of this change. After migration, any data access
to that legacy bucket is intentionally alerted.

The deployment workflow never publishes state, plans, outputs, or provider
diagnostics. See the [Terraform operations guide](terraform-operations.md) for
the normal deployment path.
