# Infrastructure architecture

The reference configuration runs CraftedSignal on Google Cloud. Terraform
defines cloud resources; Kubernetes manifests and Helm charts define workloads.
The [source directories](../README.md#repository-layout) are the implementation
reference for configurable options.

## Projects and networking

The shared environment contains the image registry and federation configuration.
Production contains the application network, compute, databases, and supporting
services. Only the shared and production environments are supported; demo configuration has been retired.

Private workloads use a VPC, private service connectivity, and controlled egress.
Public application traffic passes through the configured ingress and edge
controls. Administrative access and allowed network ranges must be scoped to
the customer's environment.

## Workloads and data

GKE hosts the application, background workers, Temporal, and Threat Bot. Application
and Temporal databases use Cloud SQL with configured connectivity and service
identities. Threat Bot uses a separate Persistent Disk volume for SQLite. Object
storage is not its database filesystem.

Production application and Threat Bot releases use immutable registry digests.
Supporting chart images follow their committed tags or digests. The production
release record binds an image digest to a platform source commit and version. Terraform and deployment
automation consume that same record. Image scanning and Binary Authorization
signing form part of the configured release path.

## Operating responsibilities

Deployment administrators own cloud access, billing, domain configuration,
capacity, backup verification, and release approval. Availability and recovery
objectives depend on the selected configuration and procedures. Review
[security](security.md) and [data recovery](threat-bot-data-durability.md) when adapting
the reference deployment.
