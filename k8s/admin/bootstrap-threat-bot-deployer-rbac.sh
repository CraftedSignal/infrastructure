#!/usr/bin/env bash
set -euo pipefail

expected_context="gke_craftedsignal-prod_europe-west1_craftedsignal-prod"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
execute=false
case "${1:-}" in
  "") ;;
  --execute) execute=true ;;
  *) echo "Usage: bootstrap-threat-bot-deployer-rbac.sh [--execute]" >&2; exit 2 ;;
esac
if [[ "$(kubectl config current-context)" != "$expected_context" ]]; then
  echo "Refusing TI bootstrap in an unexpected Kubernetes context." >&2
  exit 1
fi

# Bootstrap is an administrator operation. CI never creates namespaces,
# storage classes, admission/network boundaries, or its own authorization.
args=(--context "$expected_context" apply --server-side
  --field-manager=craftedsignal-admin-bootstrap)
if [[ "$execute" != true ]]; then args+=(--dry-run=server); fi
for file in namespace storageclass networkpolicy-default-deny networkpolicy-egress limitrange resourcequota keeper; do
  args+=(--filename "$repo_root/k8s/threat-bot/$file.yaml")
done
args+=(--filename "$repo_root/k8s/rbac/threat-bot-deployer-role.yaml"
  --filename "$repo_root/k8s/rbac/threat-bot-deployer-rolebinding.yaml")
kubectl "${args[@]}"
if [[ "$execute" == true ]]; then
  echo "TI bootstrap applied. Reduce the deploy IAM role before verifying namespace isolation."
else
  echo "TI bootstrap validated server-side; no resources changed."
fi
