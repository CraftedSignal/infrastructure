# Operator SQLite recovery

`online_backup.py` prepares a temporary restricted Job, creates an online SQLite
backup from a read-only source mount, and captures it into encrypted local storage.
It never applies Kubernetes resources or deploys an application.

`utility.Dockerfile` and `utility-record.json` record the reviewed utility recipe,
official base digest, actual AR manifest/config digests, and hashes of private
scan/attestation evidence. A rebuild must be rescanned and approved at its actual
new digest; the recipe does not promise identical build timestamps or bytes.
Raw reports and production database material stay outside this repository.
The runtime security scanner reads the record's image reference as the pin for
this utility, so a Job that runs the recorded digest passes a scheduled scan.
[`ti-bot-keeper`](../../k8s/threat-bot/keeper.yaml) runs the same image all the time.
Change both files together, then apply the keeper again with
`k8s/admin/bootstrap-threat-bot-deployer-rbac.sh`.

Before execution, verify the one live writer, PVC/PV, quota, enforced Binary
Authorization, utility attestation, and retained disk snapshots. Render the Job
using the current writer's `pod-template-hash` and a reviewed immutable utility
reference from the record:

```sh
python3 tools/threat-bot-recovery/online_backup.py render \
  --image "$UTILITY_IMAGE" --writer-hash "$WRITER_HASH" --name "$BACKUP_JOB" \
  > "$PRIVATE_REVIEW_DIRECTORY/job.json"
kubectl apply --dry-run=server -f "$PRIVATE_REVIEW_DIRECTORY/job.json" -o json \
  > "$PRIVATE_REVIEW_DIRECTORY/job-admission.json"
```

Also project a standalone temporary Pod from the exact Job template and perform
its server-side dry-run. Job admission alone does not exercise Pod/image admission.
Inspect both results, including any Autopilot mutations, before approving the exact
manifest. A dry-run does not prove scheduling or filesystem access.

The Job requests the existing on-demand compute class and requires the same host
as the current writer. Both PVC source and container mount are read-only. It omits
`fsGroup`, mounts no secrets, disables the service-account token, and uses a label
that receives only namespace default-deny networking. Its writable `emptyDir` is
separate; all backup files are mode 600. The existing RWO claim permits multiple
pods on the same node; see [Kubernetes access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes).

The script uses SQLite `mode=ro`, a bounded read transaction, and the
[online backup API](https://www.sqlite.org/backup.html). A live WAL database must
already have readable WAL/SHM files; otherwise it fails closed. It never uses the
`immutable` shortcut or checkpoints the source; see
[read-only WAL databases](https://www.sqlite.org/wal.html#read_only_databases).
It checks the destination, converts only that destination to a standalone DELETE
journal database, records hashes/schema/table counts privately, marks readiness
after metadata is closed, then waits at most 900 seconds for capture.

After an approved Job has completed the backup and its Pod is Ready, inspect its
image, UID, same-host placement, restrictions, and source writer readiness. Capture
through the operator's existing pod-exec permission:

```sh
python3 tools/threat-bot-recovery/online_backup.py capture \
  --pod "$BACKUP_POD" --directory "$NEW_PRIVATE_BACKUP_DIRECTORY"
```

The destination directory must not exist, must be outside this repository, and
must reside on the operator's FileVault-enabled disk. Capture sends binary stdout
straight to a mode-600 file, checks its exact size/hash and SQLite state, and keeps
the metadata privately. It never prints database rows or captured binary stdout.

For application rehearsal, preserve the backup and copy it into a separate local
Podman volume. Use the actual released immutable image, UID/GID 1000, read-only
root, no network, no credentials, dropped capabilities, and only the copy writable.
Use a minimal config with `db.path` pointing to the copy and
`pipeline.auto_publish: false`, and run only `drafts list` with output captured
privately. Compare integrity, foreign keys, schema hash, user version and every
table count before/after. Do not run the service or publishing/replay commands.

Retain private evidence of the source image/PVC/PV, signed utility digest, exact
reviewed Job/script hashes, Pod UID/node, capture checksum, and final released-image
rehearsal. Delete only the temporary Job after capture; its `emptyDir` is disposable.
Never delete, prune, relabel or rebind the original PVC or source workload.

```sh
python3 -m unittest discover -s tools/threat-bot-recovery -p 'test_*.py'
```
