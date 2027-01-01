# Threat Bot workload boundaries

These are the sole authoritative Threat Bot production manifests. The
`deploy-threat-bot.yml` workflow imports the public release and deploys only the
reviewed committed image/configuration pair. Its explicit
`THREAT_BOT_RELEASE_ENABLED=true` gate remains required; see the
[release runbook](../../docs/threat-bot-release-runbook.md). The former duplicate
manifest directory and private-source deployment workflow have been retired.
Existing Kubernetes names and the database claim remain `ti-bot` and
`ti-bot-data`; this source cleanup does not rename or recreate live resources.

The namespace defaults to denying inbound and outbound pod traffic. Only the Threat Bot
workload receives egress exceptions for the cluster DNS resolvers, GKE Workload
Identity metadata, and public HTTP/HTTPS destinations. Public HTTPS includes
Google APIs used for EU Vertex inference and batch objects, GitHub publishing,
notification dispatch and WSS discovery. Public HTTP remains necessary for
advisory links and redirects. Private, cluster, link-local and other special
IPv4 ranges are excluded from that public exception. There is no inbound Threat Bot
service; kubelet health probes remain node-to-pod traffic.

This is a network boundary, not a hostname allowlist or a guarantee about where
an external website processes data. Kubernetes NetworkPolicy does not filter
HTTP hostnames. Restricting public source hosts further requires an application
URL policy or a reviewed egress proxy; blocking all public destinations would
disable the collector's purpose.

The LimitRange matches the deployed container's resource settings, including
GKE's existing ephemeral-storage default. The ResourceQuota bounds aggregate
pod, CPU, memory and storage allocations while allowing a second pod/claim for
controlled recovery. It does not increase replicas: the deployment keeps one
SQLite writer and a Recreate strategy. The retained database claim requests
2 GiB; the existing 5 GiB quota still allows a second full-sized recovery claim.
The expandable storage class grows the existing claim in place. Verify both
claim capacity and filesystem free space after deployment before maintenance.

The workload retains the reviewed on-demand compute class and bounded publisher
cache. `/app/cache/publisher` uses a separate 512 MiB `emptyDir` under the read-only
runtime; cache loss is safe and does not touch the SQLite PVC. Configuration and
image changes take effect through the reviewed release pin and explicit deployment.

[`keeper.yaml`](keeper.yaml) starts the bot again when a maintenance pause is
forgotten; see [how to pause the bot](../../docs/threat-bot-release-runbook.md#pausing-threat-bot).
It can reach the Kubernetes API and nothing else, and can change only the bot's
replica count and the ConfigMap that holds its own clock.
`bash k8s/tests/threat-bot-keeper.sh` runs it in a throwaway cluster.

An administrator owns Namespace, StorageClass, network/resource boundaries, the
keeper and the namespace Role/RoleBinding. Validate that bootstrap with
`bash k8s/admin/bootstrap-threat-bot-deployer-rbac.sh`; `--execute` explicitly applies it.
Bootstrap the Role/RoleBinding before reducing the existing deploy IAM custom
role to GKE discovery/connect only. Then verify the deploy identity can update
the four workload manifests and cannot modify other namespaces, Secrets, RBAC,
NetworkPolicy, ResourceQuota or LimitRange. The existing broad IAM role must be
reduced before namespace isolation is effective.

CI applies only `configmap.yaml`, `deployment.yaml`, `pvc.yaml` and
`serviceaccount.yaml`. Its namespace Role permits their creation/updates and
rollout reads. It cannot change the operator-owned boundaries. After the
reviewed rollout, exercise DNS, token refresh, EU Vertex/GCS batch work, public
source retrieval and publication, and watch for new network timeouts. Keep the
previous policies available for operator rollback; do not broaden private
egress to repair a public dependency failure.

Run `bash k8s/tests/threat-bot-boundaries.sh` and
`bash k8s/tests/threat-bot-deployer-rbac.sh` for destination/port, resource headroom
and exact authorization checks. These complement API validation; they do not
prove that live IAM or the dataplane has applied a policy.

References:

- [GKE Cloud DNS and NodeLocal DNSCache](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/nodelocal-dns-cache)
- [GKE network policies and Workload Identity metadata](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/network-policy)
- [Kubernetes network policy behavior](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
