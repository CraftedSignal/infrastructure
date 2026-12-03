# Local operator release handoff

The default production path remains the protected GitHub workflow and its schema
2 hosted validation record. When an authorized operator explicitly performs the
handoff locally, schema 3 records that human approval honestly. It does not claim
a GitHub run or independent validation. It uses the same real main-ref GitHub
provenance, immutable source/GHCR/Artifact Registry tuple, configuration hash,
scan policy, paired-pin review and normal KMS/Binary Authorization controls.
Neither this tooling commit nor preparation activates the canonical deployment.

Use a trusted operator machine with Git, GitHub CLI, Skopeo, Podman, Ruby, Google
Cloud SDK and Trivy **0.76.2**. Its existing Google credential must be the directly
authenticated, authorized human supplied privately in `HUMAN_OPERATOR_EMAIL`.
The tool never discovers an expected identity from state, IAM or repository
history. Service-account impersonation, injected token files and a different
active credential fail closed. No identity or privilege is granted here.

Preparation must run from a clean committed infrastructure tree, including this
tool and the reviewed canonical configuration. Review the compatible application
release against the latest deployed source first; tag ancestry alone cannot
establish parity with newer private production fixes. Keep current runtime
identities, the 512 MiB publisher-cache volume and required publication site URL.
Complete an isolated restore rehearsal with the exact final release and a
verified production backup before deployment.

## Prepare and review private evidence

Set `HUMAN_OPERATOR_EMAIL` privately without adding it to shell history, source,
Terraform state inputs or a committed record. Set `VERSION` to the reviewed,
published stable release. GHCR must permit an anonymous digest pull; a private
package fails rather than using cached personal registry credentials.

```sh
umask 077
: "${HUMAN_OPERATOR_EMAIL:?Supply the authorized human identity privately}"
: "${VERSION:?Select the reviewed stable application release}"
export HUMAN_OPERATOR_EMAIL
PACKET_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/threat-bot-operator.XXXXXXXX")"
EVIDENCE="$PACKET_ROOT/validation"
python3 -I -B tools/threat-bot-release/prepare_operator.py \
  --version "$VERSION" --config k8s/threat-bot/configmap.yaml \
  --evidence-directory "$EVIDENCE" > "$PACKET_ROOT/preparation.sha256"
```

The tool downloads only published metadata and public Git history. It verifies
both the release record and immutable OCI image using the exact release workflow,
`refs/heads/main`, full source SHA and GitHub-hosted runner policy. It inspects
digest/platform/OCI labels, scans the actual remote digest, then runs version and
configuration validation by immutable local image ID. Containers have no network,
host proxy environment, writable root, capabilities or credentials. They run as
UID/GID 1000; only the extracted configuration is mounted, read-only. Presence-only
notifier/Brave placeholders do not establish runtime Secret provisioning or
remote service availability.

Both scans include image configuration (environment/history) secret checks.
The full scan rejects secret findings at every severity and fixable HIGH/CRITICAL
vulnerabilities, in addition to the normal policy scan. Tool versions and current
database metadata are retained. No scan suppression file or custom secret config
is loaded. Empty temporary Docker/registry configuration isolates intended
anonymous OCI reads while normal GitHub API authentication remains available.
No registry login, mirror, signing, manifest change or deployment occurs.

Review actual private provenance outputs, full scans (including unfixed findings),
offline results and source ancestry before proceeding. The packet is mode 0700;
`operator-identity.json` is mode 0600 and contains the actual principal, observed
UTC and committed tooling SHA. Preserve the observed preparation seal separately
in the private change evidence. A hash binds evidence; it does not certify that
the operator reviewed it. Do not commit/upload the packet or raw reports.

## Mirror only after successful preparation

These are separately authorized operator writes. They require existing Artifact
Registry permissions; do not grant IAM, mint a new broad token or substitute a
locally loaded archive if the genuine public digest cannot be read.

```sh
SOURCE_IMAGE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image"])' "$EVIDENCE/release-record.json")"
SOURCE_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["revision"])' "$EVIDENCE/release-record.json")"
TARGET_IMAGE="europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot:$VERSION"
AR_AUTH="$PACKET_ROOT/ar-auth.json"
gcloud auth print-access-token | skopeo login --authfile "$AR_AUTH" \
  --username oauth2accesstoken --password-stdin europe-west1-docker.pkg.dev
skopeo copy --all --preserve-digests --src-no-creds --dest-authfile "$AR_AUTH" \
  "docker://$SOURCE_IMAGE" "docker://$TARGET_IMAGE"
skopeo --override-os linux --override-arch amd64 inspect --authfile "$AR_AUTH" \
  "docker://$TARGET_IMAGE" > "$EVIDENCE/mirror-inspection.json"
rm -f -- "$AR_AUTH"
python3 -I -B .github/scripts/threat-bot-release.py capture-ghcr-operator \
  --version "$VERSION" --source-sha "$SOURCE_SHA" \
  --config k8s/threat-bot/configmap.yaml --evidence-directory "$EVIDENCE" \
  --preparation-sha256 "$(cat "$PACKET_ROOT/preparation.sha256")" \
  --bundle "$PACKET_ROOT/candidate"
python3 -I -B .github/scripts/threat-bot-release.py propose \
  --candidate "$PACKET_ROOT/candidate/candidate.json" \
  --config k8s/threat-bot/configmap.yaml \
  --manifest k8s/threat-bot/deployment.yaml --record k8s/threat-bot/release-prod.json \
  --digest "${SOURCE_IMAGE##*@}" --output-directory "$PACKET_ROOT/proposal"
```

Use shell failure handling and a cleanup trap for the temporary registry auth
file in the actual operator session. It must be removed on failure too. Capture
requires the same actual operator, clean tooling HEAD and configuration as the
sealed preparation. It verifies the complete fixed evidence inventory, scan
target/policy, image labels and **identical GHCR/AR digest**, then writes a sealed
nonsecret candidate. It accepts no hosted `run_id` or caller-supplied tooling SHA.
The committed validator records `kind: local-operator`, `principal_kind: user`,
the SHA-256 of `user:` plus the privately supplied email, actual tooling SHA/UTC,
and hashes of all private evidence. It contains no raw operator contact identity.

Review/merge the actual paired pin proposal separately from this tooling change.
The canonical configuration, manifest and paired release record are the sole
deployment authority, and the runtime scanner follows that same manifest.
Validate configuration/capacity against current production intent. Preserve
unrelated Kubernetes resources; never prune/delete them for a naming transition. `validate-pin --require-canonical --require-ghcr`
accepts schema 2 or 3 and enforces the same manifest/source/config/digest pairing.

## Verify runtime Secret prerequisites before rollout

Before a `Recreate` rollout stops the existing writer, an already-authorized
operator must check the required environment Secret keys from the reviewed
Deployment:

```sh
python3 -I -B tools/threat-bot-release/check_runtime_secrets.py \
  --manifest k8s/threat-bot/deployment.yaml \
  --context gke_craftedsignal-prod_europe-west1_craftedsignal-prod
```

This helper performs only read-only `kubectl get secret` requests in the
Deployment namespace, with an explicit context. It checks required environment
`secretKeyRef` keys in application and init containers, skips optional references,
and emits only a success count or missing requirement names. Its Go template
returns a constant presence marker; values and kubectl diagnostics are never
printed. It neither provisions nor rotates credentials. Missing, empty or
unreadable required keys block this operator preflight; use the established
private provisioning process for the existing authoritative credentials before
retrying. The notifier token is required when `notifier.url` is configured.

This check does not grant the CI deployer Secrets, Jobs or pod-exec permission.
Presence alone does not prove credential validity or service availability; keep
the release/configuration validation and approved runtime preflight too. The
offline placeholder check above proves configuration shape, not production
credential provisioning. Recheck after any runtime Secret change and immediately
before applying the committed manifests.

After that reviewed commit, the normal workflow remains available. A separately
authorized local deployment must perform the same immutable-AR scan, existing
KMS key-version-2 Binary Authorization sign/validation and four-manifest apply,
followed by rollout readiness and running-digest verification. Use the existing
production attestor/note/key and operator grants. This record does not grant
admission or bypass IAM, protection, Binary Authorization, namespace RBAC or the
backup requirement. Never invent a hosted run ID or weaken controls to work
around private Actions billing.
