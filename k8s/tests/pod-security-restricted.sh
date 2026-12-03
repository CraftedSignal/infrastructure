#!/usr/bin/env bash
# Static PodSecurity "restricted" check for raw manifests under k8s/.
# The prod namespaces (craftedsignal, temporal-system, ti-bot) enforce
# pod-security.kubernetes.io/enforce=restricted, so a pod template that
# violates the profile is rejected at admission (Jobs then loop on FailedCreate).
#
# Usage: pod-security-restricted.sh            scan k8s/ (helm templates skipped) plus the
#                                              craftedsignal chart rendered with prod values
#                                              (covers the migrate hook Job)
#        pod-security-restricted.sh FILE...    scan the given files
#        pod-security-restricted.sh --self-test  prove the check fails on a bad Job
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

if [[ "${1:-}" == "--self-test" ]]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cat >"$tmp/bad-job.yaml" <<'YAML'
apiVersion: batch/v1
kind: Job
metadata: {name: bad, namespace: temporal-system}
spec:
  template:
    spec:
      restartPolicy: Never
      hostNetwork: true
      containers:
        - name: c
          image: busybox
          securityContext:
            privileged: true
            capabilities: {add: [SYS_ADMIN]}
YAML
  if out=$("$0" "$tmp/bad-job.yaml" 2>&1); then
    echo "self-test FAILED: bad Job was accepted" >&2
    exit 1
  fi
  echo "$out"
  echo "self-test OK: bad Job rejected"
  exit 0
fi

# Default run also renders the chart with prod values: its templates are
# skipped by the glob below, but they produce pods the namespace admits.
rendered_chart=""
if [[ $# -eq 0 ]]; then
  rendered_chart=$(mktemp)
  trap 'rm -f "$rendered_chart"' EXIT
  helm template craftedsignal "$repo_root/k8s/charts/craftedsignal" \
    -f "$repo_root/k8s/charts/craftedsignal/values.yaml" \
    -f "$repo_root/k8s/charts/craftedsignal/values-prod.yaml" >"$rendered_chart"
fi

RENDERED_CHART="$rendered_chart" ruby - "$repo_root" "$@" <<'RUBY'
require "yaml"

root = ARGV.shift
files = ARGV.empty? ? Dir.glob(File.join(root, "k8s/**/*.{yaml,yml}")).sort : ARGV
rendered_chart = ENV.fetch("RENDERED_CHART", "")
files += [rendered_chart] unless rendered_chart.empty?

WORKLOADS = %w[Pod Job CronJob Deployment StatefulSet DaemonSet ReplicaSet ReplicationController].freeze

def pod_spec(doc)
  case doc["kind"]
  when "Pod" then doc["spec"]
  when "CronJob" then doc.dig("spec", "jobTemplate", "spec", "template", "spec")
  else doc.dig("spec", "template", "spec")
  end
end

def check(doc, label)
  errs = []
  spec = pod_spec(doc) or return ["#{label}: no pod spec found"]
  psc = spec["securityContext"] || {}
  containers = (spec["containers"] || []).map { |c| [c, "container"] } +
               (spec["initContainers"] || []).map { |c| [c, "initContainer"] } +
               (spec["ephemeralContainers"] || []).map { |c| [c, "ephemeralContainer"] }

  %w[hostNetwork hostPID hostIPC].each { |k| errs << "#{label}: #{k} must not be true" if spec[k] == true }
  (spec["volumes"] || []).each do |v|
    errs << "#{label}: hostPath volume #{v["name"]} is forbidden" if v.key?("hostPath")
  end
  errs << "#{label}: no containers" if containers.empty?

  containers.each do |c, kind|
    n = "#{label} #{kind} #{c["name"]}"
    sc = c["securityContext"] || {}
    errs << "#{n}: privileged must not be true" if sc["privileged"] == true
    errs << "#{n}: allowPrivilegeEscalation must be false" unless sc["allowPrivilegeEscalation"] == false
    drop = (sc.dig("capabilities", "drop") || []).map(&:to_s)
    errs << "#{n}: capabilities.drop must contain ALL" unless drop.include?("ALL")
    added = (sc.dig("capabilities", "add") || []).map(&:to_s) - ["NET_BIND_SERVICE"]
    errs << "#{n}: capabilities.add forbidden: #{added.join(",")}" unless added.empty?
    nonroot = sc.key?("runAsNonRoot") ? sc["runAsNonRoot"] : psc["runAsNonRoot"]
    errs << "#{n}: runAsNonRoot must be true (pod or container)" unless nonroot == true
    uid = sc.key?("runAsUser") ? sc["runAsUser"] : psc["runAsUser"]
    errs << "#{n}: runAsUser must not be 0" if uid == 0
    seccomp = (sc["seccompProfile"] || psc["seccompProfile"] || {})["type"]
    errs << "#{n}: seccompProfile.type must be RuntimeDefault or Localhost (pod or container)" unless %w[RuntimeDefault Localhost].include?(seccomp)
    (c["ports"] || []).each { |p| errs << "#{n}: hostPort forbidden" if p["hostPort"].to_i != 0 }
  end
  errs
end

errors = []
checked = 0
files.each do |f|
  text = File.read(f)
  next if text.include?("{{") # helm template, not raw YAML
  rel = f.sub("#{root}/", "")
  begin
    docs = YAML.load_stream(text)
  rescue Psych::SyntaxError => e
    errors << "#{rel}: YAML parse error: #{e.message}"
    next
  end
  docs.each do |doc|
    next unless doc.is_a?(Hash) && WORKLOADS.include?(doc["kind"])
    checked += 1
    errors.concat(check(doc, "#{rel} #{doc["kind"]}/#{doc.dig("metadata", "name")}"))
  end
end

if errors.empty?
  puts "OK: #{checked} pod template(s) satisfy PodSecurity restricted"
else
  warn errors.map { |e| "FAIL #{e}" }
  abort "#{errors.size} PodSecurity restricted violation(s) in #{checked} pod template(s)"
end
RUBY
