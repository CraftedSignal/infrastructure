# Infrastructure architecture

This page describes the **configuration in this repository** for CraftedSignal's
hosted production environment. It is a map for customers and reviewers, not a
live inventory or proof that every declared control is active. The Terraform
roots, module inputs, Helm values and manifests are the implementation reference.
Only `shared` and `prod` are supported here; there is no demo environment.

## System overview

```mermaid
flowchart LR
    users[Customers and users] --> edge[HTTPS ingress and Cloud Armor]
    edge --> web
    subgraph prod[Production project]
        subgraph gke[GKE Autopilot]
            web[Application]
            worker[Background workers]
            temporal[Temporal]
            bot[Threat Bot]
        end
        web --> sql[(Cloud SQL: application database)]
        worker --> sql
        web --> temporal
        worker --> temporal
        temporal --> temporaldb[(Cloud SQL: Temporal databases)]
        bot --> disk[(Persistent Disk: SQLite)]
        disk -. scheduled snapshots .-> snapshots[(Disk snapshots)]
        sql -. automated backups .-> backups[(SQL backups)]
        temporaldb -. automated backups .-> backups
        reporting[Error reporting: Cloud Run]
        notifier[Feed notifier: Cloud Run]
    end
    sources[Public threat sources] --> bot
    bot --> vertex[Vertex AI: EU location]
    bot --> feed[Public threat feed]
    shared[Shared project: Artifact Registry] --> gke
    edge --> reporting
    edge --> notifier
```

The diagram groups components for readability; it does not depict every network
hop or imply that the application and each supporting service share a single
load balancer. Application, error-reporting and notifier HTTPS front doors have
separate backends and reviewed edge configuration. Threat Bot's SQLite database
lives on a Persistent Disk; object storage is used for batch processing,
not as its database filesystem. See the [storage recovery guide](threat-bot-data-durability.md).

## Data and trust boundaries

| Boundary | Configuration and scope | What to verify |
| --- | --- | --- |
| Public edge | HTTPS front doors use load balancing and Cloud Armor. The application is a public SaaS; private workload networking does not make the front door private. | Effective ingress, WAF, certificate and DNS settings. |
| Workloads and databases | GKE runs the application, workers, Temporal and Threat Bot. Cloud SQL uses private connectivity; workloads use distinct service identities. Kubernetes network policies define workload boundaries. | Effective IAM, database grants, network policies and deployed versions. |
| Stored data and recovery | Cloud SQL backups and Threat Bot disk snapshots are configured. Supported resources use customer-managed encryption keys. | Backup freshness, key access, restore drills and the actual recovery objectives. A backup is not proof of a successful restore. |
| AI and external services | Threat Bot configuration uses Vertex AI in the `eu` location and ingests public threat sources. Other application integrations and AI endpoints depend on runtime configuration. | Which data each enabled integration sends, endpoint location, provider terms and retention for the actual deployment. |
| Regional boundaries | The production default region is `europe-west1`; selected resources and Vertex AI use the `eu` multi-region. Resource-location policies cover supported resources, not every global service or all data processing. | Existing global log buckets, automatically replicated secrets and external processing before making an EU-residency claim. |
| Secrets and administrative access | Secret Manager holds credential payloads; short-lived federation and workload identities are configured for supported paths. State and plans are confidential. | Effective grants, secret replication and rotation, privileged access and tested emergency recovery. |

These statements describe the intended configuration, not a certification, an
availability commitment or a complete inventory of subprocessors. See the
[security model](security.md) and [GCP guardrails](../terraform/environments/shared/SECURITY_GUARDRAILS.md)
for documented exceptions and remaining migrations. Obtain deployment-specific
assurances and evidence through the agreed customer channel.

## Change and release boundary

```mermaid
flowchart LR
    change[Reviewed source change] --> checks[Credential-free source checks]
    checks --> pin[Reviewed immutable image and source pin]
    pin --> execution[Private deployment execution]
    execution --> registry[Image scan and registry]
    registry --> attest[Binary Authorization attestation]
    attest --> rollout[GKE rollout]
    execution --> tf[Terraform: shared then production]
```

This illustrates the configured release path and required private execution
boundary; the separate private controller still must be implemented and verified
before this repository can be made public. Application and Threat Bot releases
have different import and approval steps. See [deployment](deployment.md) and
[repository controls](repository-security.md) for the exact workflows and migration
gates. A successful source check does not prove the running deployment matches
the source; operators must verify deployment and drift independently.

## Which repository should I read?

This repository describes the hosted environment, including local production
composition and operational manifests. The separately maintained public
[Terraform package](https://github.com/CraftedSignal/terraform) provides a
reusable GCP infrastructure module for customer deployments. Production pins a
specific module commit; a customer module release is not, by itself, evidence of
what is deployed in the hosted service. The package excludes the Terraform
backend, customer DNS, Kubernetes releases and secret payloads.

Deployment administrators own access, billing, domain configuration, capacity,
release approval and backup verification for their environment. Review the
[operations guide](operations.md) for recovery and monitoring responsibilities.
