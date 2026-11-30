# kms-version-cleanup

Destroys the Cloud KMS key versions in a key ring that nothing uses any more.
Cloud KMS bills every rotated version until it's destroyed, and has no setting
that destroys them. It leaves proving that a version is unused to us. The
`kms-version-cleanup` module in `terraform/modules` runs this job weekly on
Cloud Run.

## How it decides

For every symmetric key in the key ring (signing keys don't rotate):

1. **Who can use the key.** It collects the members that hold an
   encrypt/decrypt role on the project, the key ring or the key. It only
   destroys versions of a key that nothing but these service agents can use:

   | Service agent | What it checks |
   |---|---|
   | Cloud SQL | Instance disks, the version each instance was created with (Cloud SQL needs it for the instance's lifetime), point-in-time recovery logs, and every backup |
   | Cloud Storage | Every object in every bucket of the project, including old generations and soft-deleted objects |
   | Secret Manager | Every secret version that isn't destroyed, global and regional |

   If anyone else can use the key, for example GKE for Secrets encryption or
   the app for tenant keys, it keeps every version of that key.
2. **What still needs each version.** It keeps the primary version, the newest
   version, any version replaced less than `MIN_RETIRED_DAYS` ago (default
   30), and any version that the checks above find in use.
3. **The rest gets destroyed.** Cloud KMS waits for the key's
   scheduled-destruction period (30 days) before the version is gone. A Slack
   alert fires for every destruction, so it can still be restored.

If a check fails, the job keeps that key's versions and exits with an error,
which also alerts.

## Build and deploy

Use the **Deploy KMS Version Cleanup** workflow in the infrastructure repository,
dispatched from `main`. It builds this tool from that checked-out commit, scans
and publishes the image to Artifact Registry. Submit the resulting immutable
digest in a reviewed pull request updating `terraform/environments/prod/kms_version_cleanup.tf`.
After merge, apply the production Terraform root to update the Cloud Run job.
Verify it with a separately authorized dry run. The publisher cannot push commits
or deploy to production. Do not build or push production images from a local checkout.

To check an image's trust store without invoking cleanup:

```sh
sh test-image.sh IMAGE
```

The check loads Go's system certificate pool as the image's non-root user with
networking disabled. It needs no credentials. Set `CONTAINER_ENGINE=docker`
to use Docker instead of Podman.

To see what it would do without destroying anything, run it locally:

```sh
PROJECT_ID=craftedsignal-prod PROJECT_NUMBER=589210153874 \
KEY_RING=projects/craftedsignal-prod/locations/europe-west1/keyRings/craftedsignal-prod \
DRY_RUN=true go run .
```

You can also run the deployed job with `--update-env-vars DRY_RUN=true`.
