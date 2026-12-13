# Query converter reporting and Pages

This is a separate Terraform root and state prefix. It creates a dedicated Google Cloud reporting project. The separate
`../query-converter-github` root owns the public repository and GitHub Pages
and can be planned/applied without this root or any paid cloud resources. It does not change application
production, shared WAF, private GitHub OIDC trust, or existing worktrees.

`container_image = ""` provisions the project, registry, score key,
identities and private logging, with reporting disabled in the frontend. A
nonempty digest pin also creates Cloud Run and the paid HTTPS edge. A bootstrap
mock plan contains 18 creates; an enabled mock plan contains 29 creates. These
are provider-mocked plans, not proof of organization-policy admission or a live
deployment. The real authenticated plan is a required deployment gate.

## Costs to approve before enabling the edge

Cloud Armor Standard currently charges about $5/month per policy and $1/month
per rule (8 configured rules including the default: about $13/month), plus
$0.75/million globally scoped requests. A dedicated global external Application
Load Balancer starts at $0.025/hour (about $18.25 for 730 hours); there can be
additional external IPv4 and data-processing charges. Budget **at least about
$31.25/month fixed edge cost**, before IPv4, egress, storage, assessment and
runtime usage, taxes or currency conversion. This project must not be enrolled
into a paid Cloud Armor Enterprise subscription accidentally. An inherited
Enterprise subscription can change this estimate materially. No subscription
is created by this root.

Cloud Run scales to zero, with one active instance maximum per revision. The
collector limits its accepted/attempted POST work to 30 requests/minute per
process; Cloud Armor bounds POST traffic to 10/minute per peer IP. Google
Cloud Fraud Defense/reCAPTCHA currently includes the first 10,000 monthly
assessments free, subject to the linked product's current billing tiers.
Logging and Artifact Registry also have usage charges. Set the project budget
through the organization's established budget workflow before enabling traffic.

Reusing existing infrastructure was checked: `shared-waf` is at its advanced
rule quota and also owns challenge-based rules for unrelated applications.
The existing error-reporting module owns its own URL map/frontend. Cross-state
adoption would increase coupling and require modifying production ownership.
This isolated root deliberately pays the separate frontend cost.

Sources, checked 2026-12-13:
[Cloud Armor pricing](https://cloud.google.com/armor/pricing),
[Load Balancing pricing](https://cloud.google.com/load-balancing/pricing),
[assessment documentation](https://docs.cloud.google.com/recaptcha/docs/create-assessment-website).

## Repository and frontend configuration

The separate GitHub-only root manages public visibility, Pages workflow mode, a `github-pages`
deployment environment restricted to main, inherited organization Actions policy, secret
scanning/push protection, vulnerability alerts, and repository variables:

| Variable/output | Meaning |
| --- | --- |
| `REPORT_ENDPOINT` | Full HTTPS `/v1/reports` URL; empty before image enablement |
| `BOT_SITE_KEY` | Regular public Enterprise **SCORE** key; empty before image enablement |
| `image_repository` | Registry path for operator-promoted collector images |
| `report_log_view` | Exact restricted log view resource |

The public Actions workflow builds with `VITE_REPORT_ENDPOINT` and
`VITE_BOT_SITE_KEY` and uses GitHub's short-lived Pages deployment token only.
No GCP credentials, repository secrets, federation provider or cloud roles are
granted to the public repository. Existing private federation remains unchanged.
Default origin is exactly `https://craftedsignal.github.io`; browser origins do
not include `/query-converter/`, so all projects on that hostname share an origin.
The optional second hostname is an additional allowlist only: publishing a
custom Pages domain and its DNS requires a separate reviewed Terraform rollout.

Load the Enterprise script only after explicit report consent and Send, then
`grecaptcha.enterprise.execute(siteKey, {action: 'report_query'})`. Put its
token in `X-Bot-Token`; never put query/token in a URL. The collector assesses
it on the backend, requires validity, score >=0.5, exact action, exact origin
hostname and a token age within two minutes. All failures deny. This uses no
Cloud Armor WAF/session token setting and no `GOOGLE_RECAPTCHA` redirect,
visible overlay, challenge page or fail-open alternative.

## Payload and privacy boundary

The collector independently confirms source completeness and structural
bounds; it accepts typed `error|unsupported` claims without rerunning conversion.
This permits explicit failure reports from a different frontend engine version.
The frontend is responsible for current result eligibility and preview freshness.

POST JSON schema version 1 has exactly the ten keys in the approved reporting
contract. Query is <=16KiB UTF-8; body is <=128KiB to permit JSON escaping and
bounded metadata. Diagnostics: up to16, `info|warning|error`, code1..96 ASCII
letters/digits/underscore/dot/hyphen, message1..1024 bytes, line/column0..16384.
Versions:1..6 entries using only the six language names, values1..128 bytes.
`requestId` is a lowercase UUID. `consent` and `completed` must be true. Unknown
keys, case aliases, duplicates, invalid UTF-8, unknown languages/statuses,
non-JSON, compressed bodies, unknown routes, URL queries and foreign origins
are rejected. Source completeness is checked again by the engine's bounded
authoritative parsers; unknown, recovered, incomplete and resource-limited
sources stay local. Server-side SHA256 fingerprints exclude the client UUID;
the server assigns its own random identity and UTC receipt time.

Duplicate suppression uses a ten-minute cache with an absolute 1,024-entry
bound; insertion evicts the oldest completed entry and rejects when all slots
are in flight. It stores fingerprints only. The global minute counter has
constant memory and uses no attacker-controlled IP/header maps. Cache/rate
state is process-local and resets on restart; overlapping rollout revisions
can each accept one copy. Cloud Logging also receives a deterministic insertId,
but it is not a distributed exactly-once store. There are no automatic retries.
For durable global deduplication a separately reviewed store would be needed.

Responses:202 accepted/already seen,400 invalid/incomplete,403 origin/bot,
405 method,413 wire size,415 media,429 bound,503 storage unavailable. Error
bodies never reflect payloads or upstream errors. No request logger exists.
Accepted reports go through the structured Cloud Logging API to one regional
30-day bucket. `_Default` excludes this log and Cloud Run access/request logs;
LB access logging is off and WAF verbosity is NORMAL to prevent payload
snippets. The runtime can write logs and assess tokens, without read access to
reports. Only explicit `report_readers` receive view access. Project/org
administrators retain their platform administrative powers. Before deployment,
inspect inherited org/folder log sinks and IAM to ensure they do not retain or
broaden access to raw reports/request URLs; this root cannot override ancestor
exports. Do not enable Error Reporting or raw report-to-issue automation.

## Blocking WAF tuning and edge admission

Cloud Run accepts only internal/LB ingress and disables its default URI. The
sole public endpoint is the HTTPS load balancer with Cloud Armor. Host/path,
method, origin and POST token/media requirements run before enforced OWASP
SQLi/XSS/LFI/RFI/RCE/protocol groups at sensitivity1 and the per-IP throttle.
Every rule has `preview=false`; no challenge/redirect action exists.

Detection queries intentionally contain SQL, regex, shell, Windows paths and
attack strings. Parsed JSON `query` and `diagnostics` fields are narrowly
excluded from managed signatures; headers, routes and the rest of the envelope
remain covered. Those fields are inert strings, validated and logged only,
never evaluated as a query or executed. Whole-body signatures can still block
legitimate content, especially escaped JSON larger than the 64KiB inspection
window. This is a known reporting-availability limit, not a local conversion
dependency. Before traffic, test the synthetic query corpus against the live
edge and verify JSON nested-field exclusion behavior. Tune only concrete
false-positive signatures with review; never flip rules to preview, exclude the
entire body, or silently disable blocking.

References:
[Cloud Run ingress/default URL](https://docs.cloud.google.com/run/docs/securing/ingress),
[WAF JSON parsing](https://docs.cloud.google.com/armor/docs/content-parsing),
[field exclusions](https://docs.cloud.google.com/armor/docs/rule-tuning),
[verbose logging risks](https://docs.cloud.google.com/armor/docs/verbose-logging),
[same-project sink authorization](https://docs.cloud.google.com/logging/docs/export/configure_export_v2),
[GitHub Pages resource](https://registry.terraform.io/providers/integrations/github/latest/docs/resources/repository_pages).

## Deployment procedure (not executed)

1. Provision the public repository first with the independent
   `../query-converter-github` root (its README has the exact repo-only commands).
   Keep its reporting inputs empty. Review the source and freeze the application
   commit. For this GCP root, supply the organization,
   billing account, dedicated project ID, Cloudflare zone and exact report
   readers. Use operator credentials for GCP/GitHub/Cloudflare; do not copy them
   into the public app. Confirm project creation, disabling Cloud Run invoker
   IAM checks, API enablement and the desired region are admitted by org policy.
2. Initialize an isolated prefix in the protected existing state backend:
   `terraform init -backend-config='bucket=REVIEWED_PRIVATE_STATE_BUCKET' -backend-config='prefix=query-converter'`.
   Keep local `.tfvars` untracked. Example nonsecret shape is in
   `terraform.tfvars.example`.
3. With the image empty, run `terraform plan -out=bootstrap.tfplan` and inspect
   every action. Only after approval, apply that saved plan. This root does not
   create or configure GitHub resources.
4. Build the **frozen application SHA** from the app root with
   `docker build --platform linux/amd64 -f server/Dockerfile --build-arg GO_IMAGE=REVIEWED_GO_IMAGE_AT_SHA256 --build-arg RUNTIME_IMAGE=REVIEWED_DISTROLESS_STATIC_IMAGE_AT_SHA256 -t REGISTRY/collector:SOURCE_SHA .`.
   Both build arguments must be immutable digest references; the runtime needs
   CA certificates and a nonroot user. The Dockerfile runs real server tests and
   compiles a static Linux binary. Inspect/scan the image, push with an operator
   or the existing private infrastructure release identity, and record its
   resolved sha256. This environment provisions no public CI publisher identity.
5. Set `container_image` to the exact registry digest. Run `terraform plan
   -out=reporting.tfplan`; review the additional paid edge resources/cost and
   image pin. Apply only the reviewed saved plan with final deployment approval.
   Wait for DNS and the managed certificate to be active.
6. Run `python3 tools/query-converter/verify_edge.py --endpoint
   https://query-reports.craftedsignal.io/v1/reports --run-url
   https://DEFAULT_CLOUD_RUN_HOST.run.app` from the infrastructure root. Confirm
   the ingress/default-URI fields with `gcloud run services describe` too.
   The checker sends no query or token. Exercise synthetic explicit consented
   reporting in the browser, including low-score/unavailable-token cases, WAF
   false positives, dedupe, and private log routing/retention. Real origins,
   assessment and edge delivery cannot be proven by provider mocks.
7. Copy this root's `frontend` output into the GitHub root's `report_endpoint`
   and `bot_site_key` inputs; review/apply that variable-only plan. Rebuild Pages
   after the public variable updates. Verify local
   conversion offline and no network traffic until consented Send. Disable
   reports in the frontend if edge verification fails; conversion remains local.

Checks before deployment:

```
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
terraform test
cd /path/to/query-converter/server
GOWORK=off go test -race ./...
GOWORK=off go vet ./...
GOWORK=off GOOS=linux GOARCH=amd64 go build -o /tmp/query-report-collector .
```

No Docker daemon or Docker CLI was available during authoring; the Dockerfile
was not built. The native tests and Linux cross-build are independent checks,
not a claim that an image, TLS endpoint or cloud deployment is ready.
