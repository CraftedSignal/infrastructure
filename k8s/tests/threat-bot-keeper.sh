#!/usr/bin/env bash
# End-to-end test of k8s/threat-bot/keeper.yaml in a throwaway kind cluster.
#
# The keeper exists because a forgotten maintenance pause stopped the public
# feed for 38 hours. Ways it could fail us, each checked below:
#   1. it touches a bot that is running
#   2. it cuts a short maintenance pause off early
#   3. it leaves a forgotten pause in place
#   4. a second pause inherits the first one's clock
#   5. the clock starts over when the keeper's own pod is replaced
#   6. it starts the bot while a maintenance pod is working, on whatever disk
#   7. it starts the bot while a maintenance job is between two pods
#   8. a finished pod or job blocks the restart forever
#   9. it ignores a longer pause that was asked for
#  10. an unreadable request keeps the bot paused
#  11. an endless request keeps the bot paused
#  12. it loses its access and nobody notices
#  13. it may change more than the bot's replica count and its own clock
#  14. applying the manifest again restarts a keeper that was stopped on purpose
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

# Restart policy, seconds to run, volume.
pod_spec() {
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
volumes: [{name: data, $3}]
YAML
}
bot_disk='persistentVolumeClaim: {claimName: ti-bot-data}'
other_disk='emptyDir: {}'

# Applied the way k8s/admin/bootstrap-threat-bot-deployer-rbac.sh does it.
apply_keeper() {
  sed -e "s/namespace: ti-bot\$/namespace: $ns/" -e "s#$utility#$python_image#" \
    -e "s#$control_plane#$api#" -e "s/port: 443\$/port: $api_port/" \
    -e 's/--limit=3600/--limit=20/' -e 's/--longest=86400/--longest=45/' -e 's/--every=300/--every=1/' \
    "$repo_root/k8s/threat-bot/keeper.yaml" |
    kubectl apply --server-side --field-manager=craftedsignal-admin-bootstrap -f -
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
$(pod_spec Always 100000 "$bot_disk" | sed 's/^/      /')
YAML
  apply_keeper
  k rollout status deployment/ti-bot --timeout=120s
  k rollout status deployment/ti-bot-keeper --timeout=120s
}

replicas() { k get deployment ti-bot -o jsonpath='{.spec.replicas}'; }
says() {
  for _ in {1..20}; do
    k logs deployment/ti-bot-keeper | grep -F "$1" && return
    sleep 1
  done
  fail "$2"
}
# Both checks below count their seconds from here, so a slow machine cannot
# shift them past the keeper's own limits.
pause() {
  paused=$SECONDS
  k scale deployment/ti-bot --replicas=0
}
stays_paused() {
  while ((SECONDS < paused + $1)); do sleep 1; done
  [[ $(replicas) == 0 ]] || fail "$2"
}
starts_again() {
  until [[ $(replicas) == 1 ]]; do
    ((SECONDS < paused + $1)) || fail "$2"
    sleep 1
  done
  k rollout status deployment/ti-bot --timeout=60s
}
ask_until() { k annotate --overwrite deployment/ti-bot "craftedsignal.io/pause-until=$1"; }
in_seconds() { python3 -c 'import sys; from datetime import *; print((datetime.now(timezone.utc)+timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"; }
start_pod() {
  kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $ns}
spec:
$(pod_spec Never "$2" "$other_disk" | sed 's/^/  /')
YAML
}

case_forgotten() {
  generation=$(k get deployment ti-bot -o jsonpath='{.metadata.generation}')
  sleep 4
  [[ $(k get deployment ti-bot -o jsonpath='{.metadata.generation}') == "$generation" ]] || fail "changed a running bot"
  pause
  stays_paused 12 "cut a short pause off"
  # Straight back to zero: the keeper may never see the bot running in between.
  k scale deployment/ti-bot --replicas=1
  pause
  stays_paused 12 "a second pause inherited the first one's clock"
  starts_again 60 "left a forgotten pause in place"
}
case_replaced() {
  pause
  stays_paused 10 "cut a short pause off"
  since=$(k get configmap ti-bot-keeper -o jsonpath='{.data.since}')
  k delete pod -l app.kubernetes.io/name=ti-bot-keeper
  starts_again 90 "a replaced keeper left a forgotten pause in place"
  says "\"since\": \"$since\"" "the clock started over when the keeper was replaced"
}
case_pod() {
  pause
  start_pod finished 0
  start_pod working 100000
  k wait pod/finished --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s
  stays_paused 30 "started the bot while a maintenance pod was working"
  says '"unfinished": ["working"]' "did not say which pod it waits for"
  k delete pod working
  starts_again 120 "a finished pod blocked the restart"
}
case_job() {
  pause
  # A suspended job is unfinished and has no pod, like one between two attempts.
  kubectl apply -f - <<YAML
apiVersion: batch/v1
kind: Job
metadata: {name: repair, namespace: $ns}
spec:
  suspend: true
  template:
    spec:
$(pod_spec Never 0 "$bot_disk" | sed 's/^/      /')
YAML
  stays_paused 30 "started the bot while a job was between two pods"
  says '"unfinished": ["repair"]' "did not say which job it waits for"
  k patch job repair --patch '{"spec": {"suspend": false}}'
  starts_again 120 "a finished job blocked the restart"
}
case_asked() {
  ask_until "$(in_seconds 40)"
  pause
  stays_paused 30 "ignored a longer pause that was asked for"
  starts_again 90 "kept the bot paused after the time asked for"
}
case_unreadable() {
  ask_until tomorrow
  pause
  starts_again 40 "an unreadable request kept the bot paused"
  says '"unreadable_pause_until": "tomorrow"' "did not report the unreadable request"
}
case_endless() {
  ask_until 2099-01-01T00:00:00Z
  pause
  stays_paused 35 "ignored a longer pause that was asked for"
  starts_again 90 "an endless request kept the bot paused"
}
case_broken() {
  k delete rolebinding ti-bot-keeper
  # A restarted container is what the "Unexpected Container Restart" alert sees.
  k wait pod -l app.kubernetes.io/name=ti-bot-keeper --timeout=60s \
    --for=jsonpath='{.status.containerStatuses[0].restartCount}'=1 || fail "kept running without access and told nobody"
}
case_stopped() {
  k scale deployment/ti-bot-keeper --replicas=0
  apply_keeper
  [[ $(k get deployment ti-bot-keeper -o jsonpath='{.spec.replicas}') == 0 ]] ||
    fail "applying the manifest again restarted a stopped keeper"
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
yes list jobs
yes get configmaps/ti-bot-keeper
yes patch configmaps/ti-bot-keeper
no patch deployments/ti-bot
no update deployments/ti-bot
no delete deployments/ti-bot
no patch deployments/ti-bot-keeper --subresource=scale
no create pods
no create pods --subresource=exec
no delete pods
no get secrets
no get configmaps
no patch configmaps/ti-bot-config
no create jobs
no delete jobs
LIST
}

cases=(forgotten replaced pod job asked unreadable endless broken stopped permissions)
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
