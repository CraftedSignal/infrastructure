#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
ruby - "$repo_root" <<'RUBY'
require "yaml"
require "ipaddr"

root = ARGV.fetch(0)
def check(ok, message)
  abort message unless ok
end
def manifest(root, name)
  path = File.join(root, "k8s/threat-bot", name)
  check(File.file?(path), "Missing TI boundary manifest: #{name}")
  YAML.safe_load(File.read(path))
end

deny = manifest(root, "networkpolicy-default-deny.yaml")
egress = manifest(root, "networkpolicy-egress.yaml")
check(deny["kind"] == "NetworkPolicy", "Default deny must be a NetworkPolicy")
check(deny.dig("spec", "podSelector") == {}, "Default deny must cover every namespace pod")
check(deny.dig("spec", "policyTypes").sort == %w[Egress Ingress], "Both traffic directions must default deny")
check(Array(deny.dig("spec", "ingress")).empty? && Array(deny.dig("spec", "egress")).empty?, "Default deny must not open traffic")
check(egress.dig("metadata", "namespace") == "ti-bot", "Egress policy belongs in the Threat Bot namespace")
check(egress.dig("spec", "podSelector", "matchLabels") == {"app.kubernetes.io/name" => "ti-bot"}, "Only the Threat Bot workload receives egress")
check(egress.dig("spec", "policyTypes") == ["Egress"], "No inbound service is required")

def labels_match?(selector, labels)
  selector.fetch("matchLabels", {}).all? { |key, value| labels[key] == value }
end
def peer_match?(peer, ip, namespace, labels)
  if peer["ipBlock"]
    block = peer["ipBlock"]
    return IPAddr.new(block.fetch("cidr")).include?(ip) &&
      !Array(block["except"]).any? { |cidr| IPAddr.new(cidr).include?(ip) }
  end
  return false if peer["namespaceSelector"] && !labels_match?(peer["namespaceSelector"], {"kubernetes.io/metadata.name" => namespace})
  return false if !peer["namespaceSelector"] && namespace != "ti-bot"
  !peer["podSelector"] || labels_match?(peer["podSelector"], labels)
end
def allows?(policy, ip, port, protocol = "TCP", namespace = "", labels = {})
  policy.fetch("spec").fetch("egress").any? do |rule|
    check(!Array(rule["ports"]).empty? && !Array(rule["to"]).empty?, "Every allow rule must bound both ports and destinations")
    rule["ports"].any? { |p| p.fetch("protocol", "TCP") == protocol && p["port"] == port } &&
      rule["to"].any? { |peer| peer_match?(peer, IPAddr.new(ip), namespace, labels) }
  end
end

# These checks exercise destinations, not YAML spelling: widening a CIDR,
# dropping an exclusion, or opening all ports must fail.
[["8.8.8.8", 443], ["8.8.8.8", 80], ["142.250.185.42", 443]].each do |ip, port|
  check(allows?(egress, ip, port), "Public HTTPS/HTTP sources and Google APIs must work")
end
%w[10.1.2.3 10.24.0.7 172.20.0.8 192.168.1.1 127.0.0.1 169.254.1.2 100.64.1.2].each do |ip|
  [80, 443, 5432, 7233].each { |port| check(!allows?(egress, ip, port), "Private/cluster backend access must remain blocked: #{ip}:#{port}") }
end
check(!allows?(egress, "8.8.8.8", 22), "Public SSH must not be opened")
check(!allows?(egress, "8.8.8.8", 53, "UDP"), "Arbitrary external DNS must not be opened")
%w[TCP UDP].each do |protocol|
  check(allows?(egress, "169.254.20.10", 53, protocol), "Cloud DNS NodeLocal resolver must work")
  check(allows?(egress, "169.254.169.254", 53, protocol), "Cloud DNS metadata resolver must work")
  check(allows?(egress, "10.96.0.10", 53, protocol, "kube-system", {"k8s-app" => "kube-dns"}), "kube-dns pod selector fallback must work")
end
[80, 8080].each { |port| check(allows?(egress, "169.254.169.254", port), "GKE Dataplane V2 Workload Identity must work") }
check(!allows?(egress, "169.254.169.254", 443), "Metadata exception must not open arbitrary ports")

quota = manifest(root, "resourcequota.yaml")
range = manifest(root, "limitrange.yaml")
deployment = manifest(root, "deployment.yaml")
pvc = manifest(root, "pvc.yaml")
check(quota["kind"] == "ResourceQuota" && range["kind"] == "LimitRange", "Namespace resource boundaries must use admission controls")
check(deployment.dig("spec", "replicas") == 1 && deployment.dig("spec", "strategy", "type") == "Recreate", "SQLite must retain one writer")
container_range = range.fetch("spec").fetch("limits").find { |item| item["type"] == "Container" }
def quantity(value)
  text = value.to_s
  return text.delete_suffix("m").to_f / 1000 if text.end_with?("m")
  {"Ki" => 1024, "Mi" => 1024**2, "Gi" => 1024**3}.each do |unit, factor|
    return text.delete_suffix(unit).to_f * factor if text.end_with?(unit)
  end
  Float(text)
end
hard = quota.fetch("spec").fetch("hard")
check(hard.fetch("pods").to_i >= 2, "Quota must leave restart/diagnostic pod headroom")
deployment.fetch("spec").fetch("template").fetch("spec").fetch("containers").each do |container|
  requests = container_range.fetch("defaultRequest").merge(container.fetch("resources").fetch("requests"))
  limits = container_range.fetch("default").merge(container.fetch("resources").fetch("limits"))
  %w[cpu memory ephemeral-storage].each do |resource|
    check(quantity(requests.fetch(resource)) <= quantity(limits.fetch(resource)), "Requests must fit container limits")
    check(quantity(limits.fetch(resource)) <= quantity(container_range.fetch("max").fetch(resource)), "Existing TI container must fit LimitRange")
    check(2 * quantity(requests.fetch(resource)) <= quantity(hard.fetch("requests.#{resource}")), "Requests need two-pod headroom")
    check(2 * quantity(limits.fetch(resource)) <= quantity(hard.fetch("limits.#{resource}")), "Limits need two-pod headroom")
  end
end
check(2 * quantity(pvc.dig("spec", "resources", "requests", "storage")) <= quantity(hard.fetch("requests.storage")), "Storage quota must allow a controlled second claim for restore")
check(hard.fetch("persistentvolumeclaims").to_i >= 2, "Restore needs a spare PVC slot")
puts "TI namespace network and resource boundary tests passed"
RUBY
