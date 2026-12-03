# Infrastructure documentation

These guides explain the configuration supplied with CraftedSignal for customers
evaluating the architecture and operators managing an authorized deployment.
Verify the settings and backup policy of your environment before relying on them.

| Guide | Contents |
| --- | --- |
| [Architecture](architecture.md) | System and release diagrams, data boundaries, and repository scope |
| [Deployment](deployment.md) | Prerequisites, reviewed releases, and rollback |
| [Security](security.md) | Identity, secrets, encryption, and disclosure controls |
| [Repository controls](repository-security.md) | GitHub settings, deployment trust, and publication gates |
| [Operations](operations.md) | Monitoring, credential rotation, and perimeter reviews |
| [Cloud SQL availability](cloud-sql-availability.md) | Zonal risk, regional HA proposal, costs, and change checklist |
| [Terraform state isolation](terraform-state-migration.md) | Dedicated backends, staged migration, Data Access audit logs, and alerts |
| [Threat Bot data recovery](threat-bot-data-durability.md) | Storage, snapshots, and restore validation |

Obtain environment-specific identifiers and access through your deployment
administrator. Credentials, customer data, plans, state, audit evidence, and
incident records belong in restricted systems outside this repository. This
directory contains maintained product documentation only.

See the [Threat Bot production handoff](threat-bot-release-runbook.md) for publication gates, exact release provenance, state compatibility and recovery.
