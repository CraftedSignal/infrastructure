# Public query-converter repository and Pages

This root provisions only GitHub resources. It has no GCP resource provider,
cloud workload identity, billing, DNS, registry or paid edge resources. It uses
the existing private GCS state backend under a separate reviewed prefix. The
backend still needs the operator's existing state access; `GITHUB_TOKEN` must
have repository administration/creation privileges in CraftedSignal.

Run the concrete repo-only plan after reviewing the frozen application and
Terraform source:

```
cd terraform/environments/query-converter-github
terraform init -backend-config='bucket=REVIEWED_PRIVATE_STATE_BUCKET' -backend-config='prefix=query-converter-github'
terraform plan -out=github.tfplan
terraform show -no-color github.tfplan
terraform apply github.tfplan
```

Apply is the final authorized provisioning step, not an authoring check. No
billing/DNS input is required. The initial plan creates six GitHub resources:
public repository; default branch; Pages workflow mode; vulnerability alerts;
Pages environment; and main deployment policy. The two
public Actions variables are omitted until both values are nonempty because
GitHub rejects empty variable values. The enabled plan has eight resources.
No paid cloud resources or existing prod/shared states are touched. Terraform
auto-initializes README on main: integrate the resulting initial commit when
pushing the app. Do not force-push over it. If the repository already exists,
import and inspect it instead of attempting a second creation.

The optional `report_endpoint` and `bot_site_key` inputs default empty. Keep them
empty for the initial Pages deployment; partial configuration also creates
neither variable. After the separately reviewed paid edge
in `../query-converter` has been applied and live verification passes, copy that
root's `frontend.REPORT_ENDPOINT` and `frontend.BOT_SITE_KEY` into these inputs,
review/apply the two public variable changes, then rebuild Pages. The public
workflow has no GCP secrets or roles. Ordinary browser conversion works with
reporting disabled.

Repository Actions inherit the authoritative organization policy. A read-only
live check confirmed Actions enabled in selected mode, SHA pinning required,
and the organization allowlist inherited by this repository. That allowlist
admits the workflow's `actions/checkout`, `actions/setup-node`,
`actions/setup-go`, `actions/upload-pages-artifact`, and `actions/deploy-pages`.
This root deliberately omits repository-level Actions permissions because
GitHub rejects such an override under the organization policy. It neither
narrows nor broadens that policy. Verify inherited admission and SHA pinning
again with read-only API checks when the organization policy or workflow changes.

The former Actions permissions resource has a Terraform `removed` block with
`destroy = false`. If its failed creation left state, the reviewed plan only
forgets Terraform ownership; it must not delete/reset live Actions permissions.
If the resource was never recorded, the block is a no-op.

If the organization currently disables new Pages sites, leave that failure
pending the separate organization-policy approval. This root does not change
organization policy. Do not retry a repository Actions override or mutate
organization settings to work around that failure. Review the full plan after
the separately approved Pages policy resolution.

Validation: `terraform fmt -check -recursive`, `terraform init -backend=false`,
`terraform validate`, `terraform test`. Provider-mocked plans exercise resource
configuration without calling GitHub or creating a repository. An actual
authenticated plan and apply remain separate deployment gates.
The mocks do not prove live organization policy or its inheritance.
