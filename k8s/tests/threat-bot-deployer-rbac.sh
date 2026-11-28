#!/usr/bin/env bash
set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
ruby - "$repo_root" <<'RUBY'
require "yaml"
root = ARGV.fetch(0)
def check(ok, message)
  abort message unless ok
end
read = ->(path) { YAML.safe_load(File.read(File.join(root, path))) }
role = read.call("k8s/rbac/threat-bot-deployer-role.yaml")
binding = read.call("k8s/rbac/threat-bot-deployer-rolebinding.yaml")
check(role["kind"] == "Role" && role.dig("metadata", "namespace") == "ti-bot", "Threat Bot permissions must be namespace scoped")
permissions = role.fetch("rules").flat_map do |rule|
  check(!rule.key?("nonResourceURLs"), "No non-resource permissions")
  rule.fetch("apiGroups").product(rule.fetch("resources"), rule.fetch("verbs"))
end
expected = []
%w[configmaps persistentvolumeclaims serviceaccounts].each do |resource|
  %w[get create update patch].each { |verb| expected << ["", resource, verb] }
end
%w[get list watch create update patch].each { |verb| expected << ["apps", "deployments", verb] }
%w[get list watch].each do |verb|
  expected << ["", "pods", verb]
  expected << ["apps", "replicasets", verb]
end
check(permissions.sort == expected.sort, "TI RBAC must authorize only its four deploy manifests and rollout reads; no Secrets, exec, RBAC or boundary writes")
check(binding["kind"] == "RoleBinding" && binding.dig("metadata", "namespace") == "ti-bot", "Threat Bot binding must stay namespace scoped")
check(binding["roleRef"] == {"apiGroup" => "rbac.authorization.k8s.io", "kind" => "Role", "name" => role.dig("metadata", "name")}, "Bind the canonical TI Role")
check(binding["subjects"] == [{"apiGroup" => "rbac.authorization.k8s.io", "kind" => "User", "name" => "sa-deploy-prod@craftedsignal-prod.iam.gserviceaccount.com"}], "Bind only the keyless TI deploy identity")
%w[configmap deployment pvc serviceaccount].each do |name|
  manifest = read.call("k8s/threat-bot/#{name}.yaml")
  check(manifest.dig("metadata", "namespace") == "ti-bot", "CI manifests must stay in ti-bot")
end
puts "TI deploy namespace RBAC tests passed"
RUBY
