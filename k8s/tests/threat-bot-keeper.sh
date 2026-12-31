#!/usr/bin/env bash
# End-to-end test of k8s/threat-bot/keeper.yaml in a throwaway kind cluster.
#
# The keeper exists because a forgotten maintenance pause stopped the public
# feed for 38 hours. Ways it could fail us, each checked below:
#   1. it touches a bot that is running
#   2. it cuts a short maintenance pause off early
#   3. it leaves a forgotten pause in place
#   4. a second pause inherits the first one's clock
#   5. it starts the bot while another pod still uses the bot's disk
#   6. a finished maintenance pod blocks the restart forever
#   7. it ignores a longer pause that was asked for
#   8. an unreadable request keeps the bot paused
#   9. an endless request keeps the bot paused
#  10. it loses its access and nobody notices
#  11. it may change more than the bot's replica count
#
# Needs kind, kubectl and a container runtime. Takes about two minutes.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d)
cluster="ti-bot-keeper-$$"
# A private kubeconfig: this test must never reach an operator's real cluster.
export KUBECONFIG="$work/kubeconfig"
cleanup() {
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# The keeper runs the recorded recovery utility. That image is private, so the
# test uses the public Python image it is built from.
record="$repo_root/tools/threat-bot-recovery/utility-record.json"
utility=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image"]["reference"])' "$record")
python_image=docker.io/library/python@$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source"]["index_digest"])' "$record")
grep -qF "image: $utility" "$repo_root/k8s/threat-bot/keeper.yaml" || {
  echo "FAIL: keeper.yaml must run the image recorded in utility-record.json" >&2
  exit 1
}

kind create cluster --name "$cluster" --wait 120s --config - <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    labels:
      cloud.google.com/compute-class: craftedsignal-confidential-sev-ondemand
YAML

# Production's control plane range and port, and this cluster's.
control_plane=172.16.0.0/28
api=$(kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[0].endpoints[0].addresses[0]}/32')
api_port=$(kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[0].ports[0].port}')

# Every case gets its own namespace, so all of them can run at once. Seconds
# stand in for the hours of the real manifest.
k() { kubectl -n "$ns" "$@"; }
fail() {
  echo "FAIL: $*"
  k logs deployment/ti-bot-keeper --tail=20 || true
  exit 1
}

pod_using_the_disk() {
  cat <<YAML
securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
terminationGracePeriodSeconds: 0
restartPolicy: $1
containers:
  - name: main
    image: $python_image
    command: [sleep, "$2"]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    resources: {requests: {memory: 32Mi, ephemeral-storage: 10Mi}, limits: {memory: 64Mi, ephemeral-storage: 10Mi}}
    volumeMounts: [{name: data, mountPath: /app/data}]
volumes: [{name: data, persistentVolumeClaim: {claimName: ti-bot-data}}]
YAML
}

install() {
  sed "s/name: ti-bot\$/name: $ns/" "$repo_root/k8s/threat-bot/namespace.yaml" | kubectl apply -f -
  for file in limitrange resourcequota networkpolicy-default-deny pvc; do
    sed "s/namespace: ti-bot\$/namespace: $ns/" "$repo_root/k8s/threat-bot/$file.yaml" | kubectl apply -f -
  done
  kubectl apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: ti-bot, namespace: $ns}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app.kubernetes.io/name: ti-bot}}
  template:
    metadata: {labels: {app.kubernetes.io/name: ti-bot}}
    spec:
$(pod_using_the_disk Always 100000 | sed 's/^/      /')
YAML
  sed -e "s/namespace: ti-bot\$/namespace: $ns/" -e "s#$utility#$python_image#" \
    -e "s#$control_plane#$api#" -e "s/port: 443\$/port: $api_port/" \
    -e 's/--limit=3600/--limit=15/' -e 's/--longest=86400/--longest=45/' -e 's/--every=300/--every=1/' \
    "$repo_root/k8s/threat-bot/keeper.yaml" | kubectl apply -f -
  k rollout status deployment/ti-bot --timeout=120s
  k rollout status deployment/ti-bot-keeper --timeout=120s
}

pause() {
  k scale deployment/ti-bot --replicas=0
  k wait pod --for=delete -l app.kubernetes.io/name=ti-bot --timeout=60s
}
ask_until() { k annotate --overwrite deployment/ti-bot "craftedsignal.io/pause-until=$1"; }
in_seconds() { python3 -c 'import sys; from datetime import *; print((datetime.now(timezone.utc)+timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"; }
start_pod() {
  kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $ns}
spec:
$(pod_using_the_disk Never "$2" | sed 's/^/  /')
YAML
}
stays_paused() {
  sleep "$1"
  [[ $(k get deployment ti-bot -o jsonpath='{.spec.replicas}') == 0 ]] || fail "$2"
}
starts_again() {
  k wait deployment/ti-bot --for=jsonpath='{.spec.replicas}'=1 --timeout=60s || fail "$1"
  k rollout status deployment/ti-bot --timeout=60s
}

case_forgotten() {
  generation=$(k get deployment ti-bot -o jsonpath='{.metadata.generation}')
  sleep 4
  [[ $(k get deployment ti-bot -o jsonpath='{.metadata.generation}') == "$generation" ]] || fail "changed a running bot"
  pause
  stays_paused 5 "cut a short pause off"
  starts_again "left a forgotten pause in place"
  pause
  stays_paused 5 "a second pause inherited the first one's clock"
}
case_disk() {
  pause
  start_pod finished 0
  start_pod working 100000
  k wait pod/finished --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s
  k wait pod/working --for=condition=Ready --timeout=60s
  stays_paused 20 "started the bot beside another pod on its disk"
  k logs deployment/ti-bot-keeper | grep -F '"pods": ["working"]' || fail "did not say which pod holds the disk"
  k delete pod working
  starts_again "a finished pod blocked the restart"
}
case_asked() {
  ask_until "$(in_seconds 32)"
  pause
  stays_paused 20 "ignored a longer pause that was asked for"
  starts_again "kept the bot paused after the time asked for"
}
case_unreadable() {
  ask_until tomorrow
  pause
  starts_again "an unreadable request kept the bot paused"
  k logs deployment/ti-bot-keeper | grep -F '"unreadable_pause_until": "tomorrow"' || fail "did not report the unreadable request"
}
case_endless() {
  ask_until 2099-01-01T00:00:00Z
  pause
  stays_paused 20 "ignored a longer pause that was asked for"
  starts_again "an endless request kept the bot paused"
}
case_broken() {
  k delete rolebinding ti-bot-keeper
  # A restarted container is what the "Unexpected Container Restart" alert sees.
  k wait pod -l app.kubernetes.io/name=ti-bot-keeper --timeout=60s \
    --for=jsonpath='{.status.containerStatuses[0].restartCount}'=1 || fail "kept running without access and told nobody"
}
case_permissions() {
  may() { k auth can-i "$@" --as="system:serviceaccount:$ns:ti-bot-keeper" 2>/dev/null || true; }
  while read -r want request; do
    # shellcheck disable=SC2086 # the request is a list of words
    [[ $(may $request) == "$want" ]] || fail "'$request' must be '$want'"
  done <<'LIST'
yes get deployments/ti-bot
yes patch deployments/ti-bot --subresource=scale
yes list pods
no patch deployments/ti-bot
no update deployments/ti-bot
no delete deployments/ti-bot
no patch deployments/ti-bot-keeper --subresource=scale
no create pods
no create pods --subresource=exec
no delete pods
no get secrets
no get configmaps
no create jobs
LIST
}

cases=(forgotten disk asked unreadable endless broken permissions)
pids=()
for name in "${cases[@]}"; do
  ( ns="keeper-$name"; install; "case_$name" ) >"$work/$name.log" 2>&1 &
  pids+=("$!")
done
status=0
for i in "${!cases[@]}"; do
  if wait "${pids[$i]}"; then
    echo "ok: ${cases[$i]}"
  else
    status=1
    echo "FAILED: ${cases[$i]}"
    tail -n 30 "$work/${cases[$i]}.log"
  fi
done
exit "$status"
