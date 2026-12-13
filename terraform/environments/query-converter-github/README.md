# Query converter repository and DNS

This isolated root owns the public `CraftedSignal/query-converter` repository,
GitHub Pages at `https://convert.craftedsignal.io`, DNS for the frontend and
`query-reports.craftedsignal.io`, and the two public reporting build variables.
It provisions no GCP runtime, paid load balancer, reserved IP or WAF. The adjacent
`query-converter` root owns the scale-to-zero reporting service.

Use the existing protected GCS backend with a separate `query-converter-github`
prefix. Supply `GITHUB_TOKEN`, `CLOUDFLARE_API_TOKEN` and the existing
`cloudflare_zone_id`; credentials are never committed. Review the saved plan
before applying:

```sh
terraform init -backend-config='bucket=REVIEWED_PRIVATE_STATE_BUCKET' -backend-config='prefix=query-converter-github'
terraform plan -out=github.tfplan
terraform show -no-color github.tfplan
terraform apply github.tfplan
```

A fresh reporting-disabled plan contains eight resources: repository, default
branch, Pages, vulnerability alerts, Pages environment/main deployment policy,
and two DNS records. Both reporting variables are omitted until the endpoint
and bot key are nonempty; an enabled plan contains ten resources. Public values
come from the GCP root after live CSRF/bot/logging verification. The frontend
works without the reporting service.

Pages must claim its hostname before its DNS record is published. Both DNS
records are unproxied CNAMEs: the frontend points to `craftedsignal.github.io`,
and the native Cloud Run mapping points to `ghs.googlehosted.com`. Native mapping
requires verified ownership of the apex domain.

`enforce_https` defaults true. During the initial custom-domain rollout only,
set it false to leave the optional API setting unset while GitHub issues its
certificate; then restore true. Explicit false is not sent to GitHub because
that update also requires an existing certificate. If a partial provider create
enables Pages but fails before claiming the domain, inspect state and import
the existing site rather than recreating it; then review the recovery plan.

Repository Actions inherit the authoritative organization selected-action
policy and SHA pinning. This root manages no repository permission override and
provides the public workflow no GCP roles, secrets or federation identity. The
`removed` block relinquishes any prior Actions permission state without changing
live policy. Workflow actions and application/container dependencies are tracked
by Dependabot in the app; providers are tracked in this repository.

New Pages creation may require a temporary organization policy exception. That
exception belongs to the existing authoritative organization Terraform in
`CraftedSignal/github-config`; restore the original settings immediately after
site creation. This root never changes organization settings.

Validation: `terraform fmt -check`, `terraform validate`, `terraform test`.
Mock tests prove configuration only; actual provider admission, DNS,
certificates and deployment require live verification.
