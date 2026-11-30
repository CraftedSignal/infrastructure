# Security model

## Identity and data protection

Use workload identities and short-lived federation restricted to the approved
repository and trusted ref. Scope runtime and deployment identities to their
tasks. Keep administrative access separate and review grants when roles change.

The Terraform modules configure customer-managed encryption keys for supported
storage and secret resources. Verify encryption, key access, rotation, network
rules, and perimeter enforcement in the deployed environment. Source declarations
alone are not an audit of live access.

Store credential payloads in the approved secret manager. Source should contain
references, not values. Keep customer data, dumps, private keys, Terraform state,
saved plans, and raw security reports out of source and public outputs.

## Change and publication controls

Install the local TruffleHog pre-push guard described in the
[repository guide](../README.md#preventing-secret-publication). CI repeats secret
and artifact checks without credential verification or raw public findings.
Claude independently reviews eligible labeled pull requests. Its separate
publisher accepts only validated file/line metadata and fixed risk categories.

These checks cannot establish that disclosure is impossible. Before publishing an
existing repository, review retained branches, tags, documents, PR copies, Actions
logs, artifacts, credentials, and cloud grants. A clean checkout does not clear
history. Revoke or rotate exposed credentials and follow GitHub's
[sensitive-data removal process](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

## GCP guardrails and remaining migrations

The shared [guardrails](../terraform/environments/shared/SECURITY_GUARDRAILS.md) restrict supported resource locations to the EU, public storage/database access, external VM addresses, ingress, and retired services. Broader service allowlists begin in observation mode. Intended application HTTPS front doors remain reviewed exceptions. Existing global resources and external processing require separate residency review and migration; source policy does not establish compliance certification.

The [repository controls](repository-security.md) define credential-free public checks, guarded deployment workflows, collaborator-only PR creation, the solo-maintainer review policy, and the separate publication gates.

## Reporting concerns

Use the private security or support channel supplied with your deployment.
Provide affected versions and impact. Share detailed evidence and customer
examples only through an approved restricted channel. Follow the
[rotation procedure](operations.md#credential-rotation) for exposed credentials.
