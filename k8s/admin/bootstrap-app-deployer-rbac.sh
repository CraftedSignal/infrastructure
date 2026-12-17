#!/usr/bin/env bash
set -euo pipefail

expected_context="gke_craftedsignal-prod_europe-west1_craftedsignal-prod"
namespace="craftedsignal"
deployer="sa-app-deploy-prod@craftedsignal-prod.iam.gserviceaccount.com"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
role="$repo_root/k8s/rbac/app-deployer-role.yaml"
binding="$repo_root/k8s/rbac/app-deployer-rolebinding.yaml"
namespace_reader_role="$repo_root/k8s/rbac/app-deployer-namespace-reader-clusterrole.yaml"
namespace_reader_binding="$repo_root/k8s/rbac/app-deployer-namespace-reader-clusterrolebinding.yaml"
execute=false

usage() {
  cat <<'USAGE'
Usage: bootstrap-app-deployer-rbac.sh [--execute]

Validates the application deploy authorization. With --execute, an
administrator applies the canonical namespaced and namespace-reader RBAC
idempotently. The deploy identity never receives permission to modify RBAC.
USAGE
}

case "${1:-}" in
  "") ;;
  --execute) execute=true ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

actual_context="$(kubectl config current-context)"
if [[ "$actual_context" != "$expected_context" ]]; then
  echo "Refusing RBAC bootstrap: current context is '$actual_context', expected '$expected_context'." >&2
  exit 1
fi

if [[ "$execute" == true ]]; then
  kubectl --context "$expected_context" apply \
    --server-side \
    --field-manager=craftedsignal-admin-bootstrap \
    --filename "$role" \
    --filename "$binding" \
    --filename "$namespace_reader_role" \
    --filename "$namespace_reader_binding"
else
  kubectl --context "$expected_context" apply \
    --server-side \
    --dry-run=server \
    --field-manager=craftedsignal-admin-bootstrap \
    --filename "$role" \
    --filename "$binding" \
    --filename "$namespace_reader_role" \
    --filename "$namespace_reader_binding" >/dev/null
  echo "RBAC manifests validated server-side; no resources changed. Re-run with --execute to apply them."
  exit 0
fi

manage_resources=(
  configmaps
  serviceaccounts
  services
  deployments.apps
  jobs.batch
  horizontalpodautoscalers.autoscaling
  networkpolicies.networking.k8s.io
  poddisruptionbudgets.policy
  podmonitorings.monitoring.googleapis.com
)

for resource in "${manage_resources[@]}"; do
  for verb in get list watch create update patch delete; do
    kubectl --context "$expected_context" auth can-i "$verb" "$resource" \
      --namespace "$namespace" --as "$deployer" | grep -qx yes
  done
done

kubectl --context "$expected_context" auth can-i get namespace/craftedsignal \
  --as "$deployer" | grep -qx yes
if kubectl --context "$expected_context" auth can-i get namespace/default \
  --as "$deployer" | grep -qx yes; then
  echo "Unsafe authorization: $deployer can read a namespace other than $namespace." >&2
  exit 1
fi

for resource in pods replicasets.apps; do
  for verb in get list watch; do
    kubectl --context "$expected_context" auth can-i "$verb" "$resource" \
      --namespace "$namespace" --as "$deployer" | grep -qx yes
  done
done

for forbidden in \
  "get secrets" \
  "list secrets" \
  "create roles.rbac.authorization.k8s.io" \
  "update roles.rbac.authorization.k8s.io" \
  "create rolebindings.rbac.authorization.k8s.io" \
  "update rolebindings.rbac.authorization.k8s.io"; do
  read -r verb resource <<<"$forbidden"
  if kubectl --context "$expected_context" auth can-i "$verb" "$resource" \
    --namespace "$namespace" --as "$deployer" | grep -qx yes; then
    echo "Unsafe authorization: $deployer can $verb $resource in $namespace." >&2
    exit 1
  fi
done

echo "Application deploy RBAC applied and verified without Secret or RBAC-management access."
