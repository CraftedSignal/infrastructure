# Query converter reporting

This isolated Terraform root creates the reporting project, private 30-day logs,
regular Enterprise SCORE key, registry, direct Cloud Run service and native
mapping for `query-reports.craftedsignal.io`. The frontend is
`https://convert.craftedsignal.io`. The user explicitly excluded WAF cost:
**no load balancer, reserved IP, Armor/WAF, Cloudflare proxy or Worker** is
provisioned. Existing application/shared state and private GitHub federation
remain unchanged. The separate GitHub root owns repository/Pages configuration;
the GitHub/DNS root owns both public DNS records.

An empty `container_image` bootstraps the project/registry/identities/logs/key;
a digest enables Cloud Run and native domain mapping. The mock plans cover
bootstrap, enabled service and rejection of mutable image tags. Mocks do not
prove live org-policy admission, ownership, certificates or delivery.

Bootstrap also enables `orgpolicy.googleapis.com` without an ingress exception.
With an image pin, one project-level `run.allowedIngress` override replaces
inheritance with the single allowed value `all`. Its parent/name use only the
dedicated reporting project's numeric ID, and Cloud Run depends on this policy.
No organization/folder, production/shared or unrelated constraints are changed.
This is the narrow exception required for the approved direct public service;
it creates no `allUsers` grant. The deployment principal needs permission to
set this project policy. Removing the image later plans removal of this override
alongside the runtime resources, restoring inherited ingress restrictions.
See the [Cloud Run ingress constraint](https://docs.cloud.google.com/organization-policy/reference/org-policy-constraints)
and [Terraform policy resource](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/org_policy_policy).

Current mock plans create 18 resources for bootstrap and 21 for enabled
reporting (including one explicit report-reader grant). A previously applied
17-resource bootstrap should plan four new resources: policy API enablement,
the project ingress override, service and domain mapping. The authenticated
plan remains the authority for actual state; inspect every action before apply.

## Native mapping and cost

`europe-west1` supports native Cloud Run domain mapping. Google issues/renews
its HTTPS certificate; publish `domain_mapping_records` through Terraform DNS,
without a CDN proxy. The deployer must verify `craftedsignal.io` ownership in
Search Console. This root creates none of the forwarding-rule/LB/IP/Armor fixed
charges. Cloud Run, Artifact Registry, Logging and assessments retain usage
charges outside their current free tiers; scale-to-zero does not guarantee a
zero bill.

Material platform limits: Google labels native mapping **Preview**, currently
not recommended for production due to latency issues. TLS 1.0/1.1 cannot be
disabled on this path. Certificates usually take about 15 minutes, potentially
24 hours. Low-traffic reporting accepts these availability limits; browser
conversion remains independent.

Primary references checked 2026-12-13:
[native domain mapping](https://docs.cloud.google.com/run/docs/mapping-custom-domains),
[Terraform mapping](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/cloud_run_domain_mapping),
[Cloud Run pricing](https://cloud.google.com/run/pricing),
[backend assessments](https://docs.cloud.google.com/recaptcha/docs/create-assessment-website).

## Host, origin, CSRF and bot contract

Public ingress/default URI remain enabled for native mapping. The collector
requires `REPORT_HOST=query-reports.craftedsignal.io`; its `run.app` Host fails 403.
This application check is not a network perimeter or bot authentication. Browser
origin must equal exactly `https://convert.craftedsignal.io`; missing, Pages,
other sibling and suffix origins fail. No query parameters are accepted.

Only after preview, sharing consent and Send, the frontend:

1. Executes the regular Enterprise score key for `report_query`, then fetches
   `GET https://query-reports.craftedsignal.io/v1/csrf` with
   `credentials: 'include'` and no query/body.
2. Reads `{csrfToken:string}` from the no-store response. A matching host-only
   `__Host-csrf` cookie contains 32 random bytes encoded as 43 base64url characters:
   `HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=600`, no Domain.
3. Rechecks the current preview and affirmative consent, then POSTs the
   consented immutable report with `credentials:'include'`, `X-CSRF-Token` and
   `X-Bot-Token`.

The HTTPS sibling domains are same-site; fetch is cross-origin. CORS allows the
exact origin, credentials:true and `Content-Type, X-Bot-Token, X-CSRF-Token`.
POST requires a constant-time header/cookie match, rejecting absent, malformed,
mismatched and duplicate tokens. Origin is always checked too. The cookie has
no user identity or query; no server token registry exists. Browser expiry is
600 seconds and each consented Send fetches a fresh token.

Backend bot verification requires valid token, score>=0.5, action exactly
`report_query`, exact frontend hostname and age<=2 minutes. Invalid/stale or
unavailable assessments deny without overlay/challenge/fail-open. Assessment
requests contain no query. Public CI receives no GCP identity or secrets.

## Bounds and private storage

GET-CSRF and attempted POST work share a 30/minute constant-memory counter per
process. Cloud Run scales to zero, maximum 1 instance per revision, concurrency 8.
There is no network WAF/edge throttle; incoming traffic can consume platform
request/runtime allowances. Counters reset on restart and rollout revisions can
overlap. These are bounded process controls, not a distributed quota/DDoS claim.

POST has the exact 10-key schema, affirmative consent/completed, typed
error/unsupported status, lowercase UUID requestId, <=16KiB UTF-8 query and
<=128KiB wire JSON. Diagnostics<=16, message<=1024bytes, code1..96 ASCII
letters/digits/underscore/dot/hyphen, positions0..16384; versions1..6 language
keys, values1..128bytes. Unknown/case-aliased/duplicate keys, compressed bodies,
invalid UTF-8, unknown routes, URL queries and oversized input fail. The engine's
bounded authoritative parsers recheck completeness; recovered/uncertain/draft
sources remain local. The server accepts typed failure claims without repeating
conversion, permitting explicit reports across engine versions. Frontend owns
current result eligibility and preview freshness.

Server identity/time/SHA256 fingerprint are assigned locally. Dedupe stores only
fingerprints in a ten-minute cache capped at 1,024 entries; full in-flight capacity
denies. State is process-local, not exactly-once. No automatic retries exist.
Accepted reports use structured Cloud Logging in one regional 30-day bucket.
_Default excludes the raw report log and Cloud Run access/request logs; the app
has no request logger and returns constant errors without payloads. Explicit
report_readers receive view access. Project/org administrators retain platform
powers: inspect inherited IAM and ancestor sinks before deployment; this root
cannot stop ancestor exports. No public raw reports, Error Reporting, analytics
or report-to-issue automation is provisioned.

## Deployment gates

1. Supply org_id, billing_account, dedicated project_id and exact report_readers.
   No Cloudflare zone/token is required here. Initialize the isolated
   query-converter prefix in the protected backend; keep tfvars private.
2. Inspect an authenticated image-empty bootstrap plan; apply only the approved
   saved plan. Verify domain ownership and inspect the dedicated project's
   run.allowedIngress override before public ingress with
   invoker_iam_disabled=true. No allUsers IAM or ancestor-policy change exists.
3. Build/scan/promote the frozen app SHA from app-root Docker context with
   server/Dockerfile. The Dockerfile contains literal reviewed Go 1.27.5-bookworm and
   distroless-static-debian13 nonroot image digests, including CA certificates.
   It tests the collector then builds static Linux; do not override the pinned
   base images. A local Podman VM can build it; no Cloud Build resources
   are required. Set container_image to the exact same-project Artifact Registry
   digest; Terraform owns the final deployment pin.
4. Review the enabled plan and no-paid-edge checker, then apply only the saved
   approved plan. Publish domain_mapping_records via reviewed Terraform DNS;
   wait for native mapping/certificate readiness.
5. Probe exact-origin credentialed GET-CSRF/cookie attributes, missing/bad CSRF,
   foreign origins, run.app Host, score failure, bounds, dedupe and restricted
   logs with synthetic reports. Run `python3 tools/query-converter/verify_edge.py --endpoint https://query-reports.craftedsignal.io/v1/reports --run-url SERVICE_RUN_APP_URL` from the infrastructure root. This probe sends no query or bot token.
6. After live verification, copy frontend.REPORT_ENDPOINT/BOT_SITE_KEY into the
   GitHub root inputs, rebuild Pages, and check zero requests before consented
   Send plus offline conversion.

Authoring checks (mock tests create no real resources):

```
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
terraform test
python3 tests/check_low_cost_plan.py
cd /path/to/query-converter/server
GOWORK=off go test -race ./...
GOWORK=off go vet ./...
GOWORK=off GOOS=linux GOARCH=amd64 go build -o /tmp/query-report-collector .
```
