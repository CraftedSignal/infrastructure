# Confidential inputs for public Terraform workflows

The Terraform workflow takes its confidential operational inputs from repository
variables while the repository is private. Once public, the same inputs must be
stored in separately named repository or environment secrets. The public path
never falls back to repository variables. Before later steps run, the workflow
masks individual strings inside JSON arrays and objects as well as each complete
secret, so transformed Terraform inputs cannot expose those strings in step
headers. The workflow does not place these inputs in job outputs.

When following the public cutover procedure, keep production execution disabled
and drain earlier runs. After the publication audit and transition, configure the
following `PUBLIC_` secrets with the **exact** existing values, using a secure
interactive secret-management interface. Do not copy values into commands,
issues, logs, or pull requests. Preserve explicit JSON such as `[]`; an empty
secret is not equivalent to an explicit empty list.

| Existing private variable | Public secret | Requirement |
| --- | --- | --- |
| `OPERATOR_ACCESS_CIDRS` | `PUBLIC_OPERATOR_ACCESS_CIDRS` | Required for shared |
| `ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS` | `PUBLIC_ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS` | Required for shared |
| `BREAKGLASS_USER_EMAILS` | `PUBLIC_BREAKGLASS_USER_EMAILS` | Required for shared, including explicit `[]` |
| `BREAKGLASS_ALERT_EMAIL` | `PUBLIC_BREAKGLASS_ALERT_EMAIL` | Required when emergency users are active |
| `BREAKGLASS_BOOTSTRAP_EXPIRES_AT` | `PUBLIC_BREAKGLASS_BOOTSTRAP_EXPIRES_AT` | Optional |
| `STATE_AUDIT_ORG_SINK_WRITER_IDENTITY` | `PUBLIC_STATE_AUDIT_ORG_SINK_WRITER_IDENTITY` | Required when the organization sink verification marker is enabled |
| `PROD_MASTER_AUTHORIZED_NETWORKS` | `PUBLIC_PROD_MASTER_AUTHORIZED_NETWORKS` | Required for production, including explicit `[]` |
| `DOWNLOADS_GITHUB_REPOSITORY_ID` | `PUBLIC_DOWNLOADS_GITHUB_REPOSITORY_ID` | Required when downloads are enabled |
| `DOWNLOADS_GITHUB_APP_ID` | `PUBLIC_DOWNLOADS_GITHUB_APP_ID` | Required when downloads are enabled |
| `DOWNLOADS_GITHUB_INSTALLATION_ID` | `PUBLIC_DOWNLOADS_GITHUB_INSTALLATION_ID` | Required when downloads are enabled |
| `DOWNLOADS_LICENSES_GITHUB_APP_ID` | `PUBLIC_DOWNLOADS_LICENSES_GITHUB_APP_ID` | Required when downloads are enabled |
| `DOWNLOADS_LICENSES_GITHUB_INSTALLATION_ID` | `PUBLIC_DOWNLOADS_LICENSES_GITHUB_INSTALLATION_ID` | Required when downloads are enabled |

Use repository secrets unless deployment environments are deliberately added and
the workflow is updated to use them; an environment secret is unavailable to a
job that does not select that environment. Keep existing deployment credentials
and all unrelated public execution controls as specified in the cutover
runbook. Validate the first authorized public plan and drift run without
printing confidential values, and review redacted logs before enabling routine
production execution. Terraform output is still confidential and must follow
the existing private-plan controls. Never enable debugging that prints process
environments, Terraform plans, or decrypted state.
