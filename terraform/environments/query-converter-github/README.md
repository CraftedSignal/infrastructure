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
billing/DNS input is required. The initial plan creates nine GitHub resources:
public repository; default branch; Pages workflow mode; vulnerability alerts;
Actions permissions; Pages environment; main deployment policy; and two public
Actions variables. (The concrete mock count is the authority for this list.)
No paid cloud resources or existing prod/shared states are touched. Terraform
auto-initializes README on main: integrate the resulting initial commit when
pushing the app. Do not force-push over it. If the repository already exists,
import and inspect it instead of attempting a second creation.

The optional `report_endpoint` and `bot_site_key` inputs default empty. Keep them
empty for the initial Pages deployment. After the separately reviewed paid edge
in `../query-converter` has been applied and live verification passes, copy that
root's `frontend.REPORT_ENDPOINT` and `frontend.BOT_SITE_KEY` into these inputs,
review/apply the two public variable changes, then rebuild Pages. The public
workflow has no GCP secrets or roles. Ordinary browser conversion works with
reporting disabled.

Validation: `terraform fmt -check -recursive`, `terraform init -backend=false`,
`terraform validate`, `terraform test`. Provider-mocked plans exercise resource
configuration without calling GitHub or creating a repository. An actual
authenticated plan and apply remain separate deployment gates.
