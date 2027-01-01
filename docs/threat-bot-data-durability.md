# Threat Bot data recovery

Threat Bot stores SQLite state on the `ti-bot-data` PersistentVolumeClaim, including
processing cursors, drafts, approvals, and publishing state. Treat this volume
and its snapshots as confidential application data.

## Storage and backup policy

The reference configuration uses `pd-balanced` Persistent Disk. The
[`ti-bot-retain-rwo` StorageClass](../k8s/threat-bot/storageclass.yaml) has reclaim
policy `Retain` for future provisioning. Verify the policy of the already-bound
PersistentVolume separately; creating a StorageClass does not change it.

Production Terraform declares daily snapshots at 04:00 UTC, seven days of
retention, and preservation of automatic snapshots after source-disk deletion.
Verify the actual schedule, disk attachment, snapshot status, region, and
retention requirements in your environment.

These snapshots are crash-consistent. Application recovery must be validated.
Keep SQLite on a supported block filesystem; object-storage mounts do not
provide its required filesystem semantics. Consult Google's
[snapshot guidance](https://docs.cloud.google.com/compute/docs/disks/snapshot-best-practices)
and [Cloud Storage FUSE limitations](https://docs.cloud.google.com/storage/docs/cloud-storage-fuse/overview).

## Verify the source volume

Use your authorized cluster context. Discover the current volume rather than
copying a disk identifier from documentation:

```bash
volume_name="$(kubectl get pvc ti-bot-data -n ti-bot -o jsonpath='{.spec.volumeName}')"
kubectl get pv "$volume_name" \
  -o jsonpath='{.spec.csi.volumeHandle}{"\n"}{.spec.persistentVolumeReclaimPolicy}{"\n"}'
```

Inspect this output privately. Confirm the disk matches the configured
`ti_bot_data_disk_name` and `ti_bot_data_disk_zone` inputs and has the expected
snapshot policy before making changes. Do not change immutable fields on a
bound claim as a migration shortcut.

Before an application or schema upgrade, also follow the
[SQLite-consistent backup and isolated application rehearsal](threat-bot-release-runbook.md#pre-deploy-backup-and-offline-restore-test).
A successful snapshot operation alone does not verify application recovery.

## Restore and validate

1. Record the deployed image, claim, disk, and selected snapshot in the private
   recovery record. Preserve the source disk.
2. Create a replacement disk from the selected snapshot in a compatible zone.
   Bind it through a separate PV/PVC with reclaim policy `Retain`.
3. Mount the replacement read-only in an isolated validation workload. Copy the
   complete database and any WAL files to scratch storage for SQLite recovery;
   never run validation writes against the source backup.
4. Run SQLite integrity checks. Verify expected cursors, pending drafts,
   approvals, and publishing state. Assess replay or duplicate-publishing risks
   before resuming external writes.
5. During the approved cutover, stop the
   [keeper and then the old writer](threat-bot-release-runbook.md#pausing-threat-bot),
   select the replacement claim, start one writer, and verify readiness and
   processing. Then start the keeper again.
6. Update Terraform's disk inputs and verify snapshots on the replacement.
   Retain the original disk until recovery is accepted.

Perform restore drills at the interval required by your recovery objectives.
Record measured recovery time and data loss privately. Snapshot creation alone
is not a verified recovery.

## Retention and rollback

Preserve the original claim and disk for controlled rollback. Do not change a
released volume back to reclaim policy `Delete` during investigation. Review
post-cutover writes before reconnecting an older database.

Snapshots preserved after source deletion need a separate cleanup decision;
they stop aging out under the deleted disk's schedule. Include retention,
access, and cost in incident closeout. See the
[snapshot schedule documentation](https://docs.cloud.google.com/compute/docs/disks/scheduled-snapshots)
for provider behavior and current limits.
