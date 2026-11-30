# GCP security guardrails

This describes the policy design and rollout procedure. Policy tests verify
configuration behavior; they do not prove live enforcement, complete EU data
residency, or certification against a compliance framework. Keep detailed live
audit evidence, credential inventories, and incident records outside this repository.

## Controls

| Scope | Control | Production compatibility |
| --- | --- | --- |
| Organization | `gcp.resourceLocations`: `in:eu-locations` | Covers actual EU regions and EU multi-regions, excluding UK/Switzerland. Prod retains its narrower Belgium + `eu` policy. |
| Organization | Deny VM external IPv4 and external IPv6 subnets; require Shielded VM and OS Login; disable serial access, nested virtualization and default networks | Extends existing prod defaults to shared and future projects; closes the IPv6 gap in the VM IP constraint. |
| Organization | Block public buckets, public SQL IPs and SQL authorized networks | Existing buckets have no public IAM grants; production SQL is private-only. |
| Organization | Cloud Run ingress: internal or internal plus Cloud Load Balancing | Existing reporting/notifier services already use the LB option; resolver is internal. |
| Organization | Permit internal LBs, classic HTTP(S) and global external managed HTTP(S) LBs | Preserves GKE Ingress and Run frontends. Blocks new public network/proxy TCP/UDP LBs. |
| Organization | Prohibit new audit-log exemptions | Existing audit configuration remains usable. |
| Prod project | Explicit SQL authorized-network, external IPv6 and Run ingress guards | Keeps security-module project defaults aligned with the organization baseline. |
| Prod/shared projects | Observe project-specific resource-service allowlists before enforcement | The proposed shared list allows GKE image streaming from Artifact Registry but no general Compute, Run or Vertex workloads; the proposed prod list excludes BigQuery. Review policy-denied audit logs before enforcement. |

The existing organization policies for domain sharing, key creation/upload,
default-SA automatic role grants, uniform bucket access and internal-only
protocol forwarding remain under their current ownership. The production IAM
domain exception needed by GKE nodes is
unchanged. Runtime service identities and public Run invoker bindings are also
unchanged: public traffic must still traverse the reviewed Application LBs.
OS Login, Shielded VM and nested-virtualization restrictions are already enforced
in prod; the root policies do not add new effective requirements to its GKE nodes.

## Exceptions and migration boundaries

- Public application, reporting, and notification HTTP(S) frontends remain
  explicit exceptions. Cloud Run backends must use internal or load-balancer-only
  ingress. This policy does not make a public SaaS private.
- Restricting resource locations covers supported resource creation and updates;
  it does not move existing storage or constrain every global API. Inventory
  legacy resources privately and migrate them before claiming full EU residency.
- Automatically replicated secrets require a new secret with user-managed EU
  replicas and a coordinated consumer switch. Do not replace live secrets in
  place or rotate database/master keys without a recovery and migration plan.
- Global AI endpoints are not made regional by organization policy. Select a
  supported EU inference endpoint and verify data-processing terms separately.
- GKE API endpoint changes require an operator/CI access-path migration. Keep
  private nodes and IAM-authenticated DNS access distinct from a public control
  plane IP allowlist; review both paths before removing either.
- Inventory every project before extending a runtime service allowlist across
  the organization. Project-specific approved services deliberately differ.
- Existing GKE node identity exceptions need compensating controls and review;
  retain the node identity exception and its compensating controls in private operator records.

## Deployment and verification

Apply the shared environment's organization policies with the existing
organization policy administrator/bootstrap identity. Do not grant the normal
prod provisioner organization-wide administration to deploy these resources.
Inspect the full plans for both environments before deployment, including any
pre-existing drift. Existing resource addresses are preserved; new policies
need a live existence check and state import if already managed elsewhere.

Service usage restrictions take effect on existing runtime resources and do not
disable enabled APIs. The project-specific allowlists default to observation in
`dry_run_spec`; the active policy retains the configured denylist until
`enforce_resource_service_allowlists` is enabled. Review Policy Denied audit
logs across routine jobs, deployments, and billing queries before enabling the
allowlists or changing the approved service sets. The repository's mock plan
cannot establish the absence of live dependency gaps. Dry-run records include operator API reads as well as workload activity;
because enforcement can deny those reads too, confirm operator inventory needs
before removing a service from an allowlist.
Both stages explicitly replace the parent; revisit them if an organization-level
service restriction is introduced later.

After deployment, verify effective policies for every organization project and exercise
the public app/reporting/notifier edges, private resolver Pub/Sub delivery,
GKE node/image startup, EU Vertex batch/inference, SQL IAM auth, secret access,
Artifact Registry release/pull and the billing cost view. Check every project before removing any of its APIs or resources.

Location and LB restrictions do not relocate or delete existing resources;
location constraints cover supported resources with selectable locations and
do not constrain every global service or all data processing. Public access
prevention can affect existing public storage grants. A child organization
policy can override a parent policy, so policy-admin IAM remains a trust boundary.

## References

- [Resource location groups and limitations](https://docs.cloud.google.com/organization-policy/restrict-locations)
- [Location restriction behavior by service](https://docs.cloud.google.com/organization-policy/reference/restrict-locations-supported-services)
- [Service usage enforcement and dependencies](https://docs.cloud.google.com/organization-policy/restrict-services)
- [Services supporting usage restrictions](https://docs.cloud.google.com/organization-policy/reference/restrict-services-supported-services)
- [Cloud Run ingress restrictions](https://docs.cloud.google.com/run/docs/securing/ingress)
- [Load balancer type constraints](https://docs.cloud.google.com/load-balancing/docs/org-policy-constraints)
- [Compute IP and IPv6 constraints](https://docs.cloud.google.com/organization-policy/reference/org-policy-constraints)
- [Secret replication and migration limitations](https://docs.cloud.google.com/secret-manager/docs/choosing-replication)
- [Cloud SQL organization policies](https://docs.cloud.google.com/sql/docs/postgres/org-policy/org-policy)
