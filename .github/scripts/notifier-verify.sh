#!/usr/bin/env bash
# This gate inspects bytes. It never starts the private notifier executable.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}" "${GITHUB_WORKSPACE:?}" "${TF_PLAN_FILE:?}"
work="$RUNNER_TEMP/notifier-promotion"
mkdir -m 700 "$work"
if ! (
  # Conditional subshells do not inherit Bash errexit semantics. Every required
  # operation must propagate its own failure, including a partial scanner JSON.
  cd "$work" || exit $?
  python3 "$GITHUB_WORKSPACE/.github/scripts/notifier-artifact.py" fetch "$work" || exit $?
  python3 "$GITHUB_WORKSPACE/.github/scripts/notifier-artifact.py" inspect "$work" || exit $?
  trivy --version > "$work/trivy-version.txt" || exit $?
  syft version -o json > "$work/syft-version.json" || exit $?
  python3 - "$work" <<'PY' || exit $?
import json,sys
from pathlib import Path
work=Path(sys.argv[1])
if work.joinpath('trivy-version.txt').read_text().splitlines()[0] != 'Version: 0.77.0': raise SystemExit(1)
if json.loads(work.joinpath('syft-version.json').read_text())['version'] != '1.57.2': raise SystemExit(1)
PY
  # Trivy's secret scanner and Syft refuse /dev/null as a configuration file.
  # Each gets an empty configuration written here: every built-in rule stays
  # on, and no file from the workspace can take its place.
  printf '{}\n' > "$work/trivy-secret.yaml" || exit $?
  printf '{}\n' > "$work/syft.yaml" || exit $?
  # Isolated new cache forces a current database fetch. Explicit flags prevent
  # .trivyignore/config defaults from suppressing unfixed or low-risk findings.
  trivy image --input "$work/new" --cache-dir "$work/trivy-cache" \
    --config=/dev/null --ignorefile=/dev/null --secret-config="$work/trivy-secret.yaml" \
    --scanners=vuln,secret --image-config-scanners=secret --pkg-types=os,library \
    --severity=UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false \
    --skip-db-update=false --list-all-pkgs=true --format=json --exit-code=1 \
    --output "$work/trivy.json" || exit $?
  govulncheck -mode=binary -scan=symbol -json "$work/feed-notifier" > "$work/govulncheck.json" || exit $?
  SYFT_CHECK_FOR_APP_UPDATE=false syft scan --config="$work/syft.yaml" --from=oci-dir \
    --scope=squashed "$work/new" --output "spdx-json=$work/sbom.spdx.json" || exit $?
  python3 "$GITHUB_WORKSPACE/.github/scripts/notifier-artifact.py" reports "$work" || exit $?
) > "$work/scan.log" 2>&1; then
  echo '::error::Notifier immutable artifact or fresh all-severity scan gate failed; diagnostics remain runner-local. No signing permitted.'
  exit 1
fi
echo 'Reviewed notifier digest, binary identity, runtime parity, fresh all-severity vulnerability and secret scans, and SBOM verified.'
