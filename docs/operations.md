# Operations

## Monitoring

Configure alert ownership, delivery, and escalation before production use.
Monitor availability, database capacity, background processing, backups, and
security notifications. Verify service health and functional behavior after
changes; deployment completion is only one signal.

Production monitoring currently routes to Slack. Terraform also configures
`help@craftedsignal.io` for selected critical availability, backup, and security
alerts; this second route takes effect only after the production change is
applied. Confirm that the mailbox accepts messages from Google's Monitoring
sender and that someone actively monitors it, then test alert delivery. Email
alone does not provide acknowledgement or escalation. Name a primary and
backup responder, choose an escalation mechanism for unacknowledged critical
alerts, and test the complete process with the people responsible. Keep personal
contact details in the restricted operations system, not this repository.

Keep notification payloads, incident records, customer examples, and diagnostic
exports in restricted systems outside this documentation.

## Cloud SQL backup monitoring

Production Cloud SQL automated-backup failures (`FAILED`, `ATTEMPT_FAILED`, or
`SKIPPED`) trigger a Cloud Monitoring log alert. A separate GitHub Actions
workflow runs every two hours, queries BackupRuns through a dedicated read-only
identity, and writes only the status and age to the `cloudsql-backup-recency`
Cloud Logging log. No successful automated backup within 36 hours, or an
unsuccessful query, emits an error event and triggers the stale-backup alert;
the workflow also fails so GitHub reports the failed check. The maximum
scheduled-detection delay is one polling interval plus GitHub scheduling delay.

Before relying on either alert, manually dispatch the workflow and confirm a
healthy status log and notification-channel delivery. For an alert-path test,
use the approved controlled procedure to emit a stale/check-error status; do not
alter production backup data or schedules. A healthy freshness check is not a
restore test: perform and document independent Cloud SQL restore drills.

## Cluster notifications

Identify the affected GKE component and version from the private notification.
Compare it with the official Google Cloud bulletin, establish whether Google or
your deployment manages the component, and assign the upgrade or support action.
Review compatibility, maintenance timing, rollout health, and rollback options.
Record resolution privately after verifying the installed version and workload
health. A notification alone does not establish application exploitability.

## Credential rotation

Scheduled Secret Manager reminders are disabled for credentials without an
automated rotator. A Pub/Sub event alone creates manual work; it does not rotate
anything. Enable a schedule only with an automated issuer replacement, consumer
cutover and verification, and safe retirement or recovery process. Current
production credentials have no such rotator and keep their existing versions.
Compromise response, issuer expiry and planned application/key migrations still
require the appropriate incident or release procedure.

When withdrawing a reminder policy, first apply and verify schedule removal,
record the affected secret names and event IDs privately, then acknowledge only
those obsolete events as cancelled policy work. Do not record them as rotated.

Identify the issuer, consumers, and rollback dependencies without copying the
credential into a ticket. Where supported, create an overlapping replacement,
store it in the approved secret manager, update consumers, and verify behavior
before revoking the old credential at its issuer. For suspected compromise,
use the incident process to decide whether immediate revocation takes priority.

Confirm revocation, remove stale copies, and record completion privately. A
secret-manager reminder does not rotate an upstream credential. Deleting a
source value does not revoke it or erase Git history and retained logs.

## Service perimeter reviews

Review VPC Service Controls observations in restricted logging. Group violations
by principal, service, method, source project, and target resource. Establish a
legitimate workflow before proposing narrowly scoped ingress or egress rules.
Do not add broad access solely to silence an alert.

Validate proposed policy in the appropriate observation or test mode. Verify
supported workflows after enforcement. Keep inventories, denied requests, and
exception evidence outside source.

## Recovery

Test restoration as well as backup creation. Preserve source volumes until
recovery is validated. Use the [Threat Bot recovery guide](threat-bot-data-durability.md)
for SQLite and the deployment's approved Cloud SQL recovery procedure for its
relational databases.

See the [Cloud SQL availability proposal](cloud-sql-availability.md) for the
current zonal risk, estimated regional HA cost, and change checklist.
