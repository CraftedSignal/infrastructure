# Production Cloud SQL availability

Production uses one PostgreSQL Enterprise instance in `europe-west1` for the
application and Temporal. As observed on 2026-11-30, it has 2 vCPUs, 7.5 GiB
RAM, 20 GiB SSD, zonal availability, automated backups, point-in-time recovery,
and 30 retained backups. A zonal outage can interrupt both services. Backup
success alone does not prove that a restore will work.

## Regional availability proposal

Regional high availability adds a standby in another zone and synchronously
replicates committed writes to both zones. It can automatically fail over on
some instance or zonal failures; it does not protect against every regional
outage, accidental deletion, bad data, or application-level failure. Existing
connections close during failover, and clients must reconnect. Google reports
approximately 60 seconds of unavailability during failover, but actual recovery
depends on the instance and clients. Maintenance can still cause downtime.
See [Google's HA overview](https://docs.cloud.google.com/sql/docs/postgres/high-availability).

Recommend regional HA for production after confirming the cost, a maintenance
window, recovery objectives, and the restore and rollback arrangements below.
No recovery-time or recovery-point objective has been agreed or verified by
this proposal. Until the change is deployed, production remains zonal.

### Estimated cost

On 2026-11-30, Google Cloud's public Cloud Billing SKU catalog listed these
on-demand USD rates for the current configuration in `europe-west1`:

| Component | Zonal | Regional HA |
| --- | ---: | ---: |
| vCPU, per hour | $0.0413 per vCPU | $0.0826 per vCPU |
| RAM, per GiB-hour | $0.007 | $0.014 |
| SSD, per GiB-month | $0.17 | $0.34 |
| Estimated total, 730 hours and 20 GiB | $102.02/month | $204.05/month |

The estimated increase is **$102.02/month**, or about $1,224/year, for the
listed compute and storage only. Actual billed amounts depend on the number of
hours, disk growth, contract prices, currency, taxes, backups, networking and
other charges. Check [current Cloud SQL pricing](https://cloud.google.com/sql/pricing)
and the billing account before scheduling the change.

## Change and recovery checklist

1. Agree on the budget, maintenance window, recovery objectives and responders.
   Confirm a recent backup and perform an isolated restore drill; record the
   result and duration in the restricted operations system. Confirm that the
   application and Temporal reconnect successfully after database disruption.
2. Review the single intended Terraform change from `ZONAL` to `REGIONAL` in
   `terraform/environments/prod/main.tf`. Create a fresh full production plan
   using the actual retained inputs. Investigate unrelated changes using an
   authorized private review procedure before applying; the hosted workflow
   exposes only a limited change overview and does not offer full plan review. Do not
   publish the plan or state.
3. During the agreed window, apply the reviewed plan using the authorized
   production deployment process. Enabling HA on an existing instance restarts
   it; Google says it usually takes minutes but can take up to an hour and
   cannot be stopped once started. See [enable HA](https://docs.cloud.google.com/sql/docs/postgres/configure-ha).
4. Verify the live instance reports `REGIONAL`, application and Temporal
   behavior is healthy, backup monitoring is healthy, and a fresh full plan is
   clean. Schedule a separately coordinated failover exercise; do not assume
   that enabling HA proves application reconnection or alert delivery.
5. If rollback is needed, assess the impact and recovery state first. Returning
   to zonal requires another configuration change and restart; it is not an
   instantaneous undo. Preserve backups and record the decision and results
   privately. Never restore over production solely to test a backup.

Use the existing [operations guide](operations.md) for backup monitoring and
incident response. A regional failover is not a substitute for an independently
tested backup, point-in-time recovery, or a regional-disaster recovery plan.
