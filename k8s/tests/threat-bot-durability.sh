#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

ruby - "$repo_root" <<'RUBY'
require "yaml"
require "json"

root = ARGV.fetch(0)

def assert_equal(actual, expected, message)
  return if actual == expected
  abort "#{message}: got #{actual.inspect}, want #{expected.inspect}"
end

storage_class_path = File.join(root, "k8s/threat-bot/storageclass.yaml")
abort "Threat Bot retained StorageClass is missing" unless File.file?(storage_class_path)

storage_class = YAML.safe_load(File.read(storage_class_path))
assert_equal(storage_class["kind"], "StorageClass", "Threat Bot storage kind")
assert_equal(storage_class.dig("metadata", "name"), "ti-bot-retain-rwo", "Threat Bot StorageClass name")
assert_equal(storage_class["provisioner"], "pd.csi.storage.gke.io", "Threat Bot storage provisioner")
assert_equal(storage_class["reclaimPolicy"], "Retain", "Threat Bot reclaim policy")
assert_equal(storage_class["volumeBindingMode"], "WaitForFirstConsumer", "Threat Bot volume binding mode")
assert_equal(storage_class["allowVolumeExpansion"], true, "Threat Bot volume expansion")
assert_equal(storage_class.dig("parameters", "type"), "pd-balanced", "Threat Bot disk type")

# storageClassName is immutable on the already-bound production claim. The
# retained class is for a controlled restore/re-provision only; normal manifest
# applies must remain safe for the live PVC.
pvc = YAML.safe_load(File.read(File.join(root, "k8s/threat-bot/pvc.yaml")))
abort "live Threat Bot PVC must not be remapped during a normal deploy" if pvc.fetch("spec").key?("storageClassName")
assert_equal(pvc.dig("metadata", "name"), "ti-bot-data", "existing PVC identity")
assert_equal(pvc.dig("metadata", "namespace"), "ti-bot", "existing PVC namespace")
assert_equal(pvc.dig("spec", "accessModes"), ["ReadWriteOnce"], "single-disk access")
# Keep the reviewed in-place expansion pinned; never shrink the live claim.
assert_equal(pvc.dig("spec", "resources", "requests", "storage"), "2Gi", "reviewed PVC request")

deployment = YAML.safe_load(File.read(File.join(root, "k8s/threat-bot/deployment.yaml")))
assert_equal(deployment.dig("metadata", "name"), "ti-bot", "existing deployment identity")
assert_equal(deployment.dig("metadata", "namespace"), "ti-bot", "existing namespace")
assert_equal(deployment.dig("spec", "replicas"), 1, "SQLite has exactly one writer")
assert_equal(deployment.dig("spec", "strategy", "type"), "Recreate", "writers must never overlap")
assert_equal(deployment.dig("spec", "revisionHistoryLimit"), 1, "bounded deployment history")
selector = {"app.kubernetes.io/name" => "ti-bot"}
assert_equal(deployment.dig("spec", "selector", "matchLabels"), selector, "immutable deployment selector")
pod_labels = deployment.dig("spec", "template", "metadata", "labels")
selector.each do |key, value|
  assert_equal(pod_labels.fetch(key), value, "matching pod selector label #{key}")
end
pod = deployment.dig("spec", "template", "spec")
assert_equal(pod["serviceAccountName"], "ti-bot", "existing workload identity")
%w[runAsUser runAsGroup fsGroup].each { |field| assert_equal(pod.dig("securityContext", field), 1000, "existing volume ownership #{field}") }
assert_equal(pod["containers"].length, 1, "one application container")
container = pod["containers"].first
# Durable publication recovery finishes before the health listener starts.
startup = container.fetch("startupProbe")
assert_equal(startup.fetch("httpGet"), {"path" => "/healthz", "port" => "health"}, "Threat Bot startup health endpoint")
startup_window = startup.fetch("periodSeconds") * startup.fetch("failureThreshold")
abort "Threat Bot startup recovery window is less than ten minutes" if startup_window < 600
abort "rollout progress deadline must cover startup recovery" unless deployment.fetch("spec").fetch("progressDeadlineSeconds") > startup_window
assert_equal(container["name"], "ti-bot", "stable container identity")
assert_equal(container["args"], ["-config=/app/config/config.yaml", "run"], "production configuration selection")
assert_equal(container.dig("securityContext", "readOnlyRootFilesystem"), true, "read-only runtime")
data_mount = container.fetch("volumeMounts").find { |mount| mount["name"] == "data" }
assert_equal(data_mount["mountPath"], "/app/data", "persistent database mount")
data_volume = pod.fetch("volumes").find { |volume| volume["name"] == "data" }
assert_equal(data_volume.dig("persistentVolumeClaim", "claimName"), "ti-bot-data", "existing claim binding")
account = YAML.safe_load(File.read(File.join(root, "k8s/threat-bot/serviceaccount.yaml")))
assert_equal(account.dig("metadata", "annotations", "iam.gke.io/gcp-service-account"), "ti-bot@craftedsignal-prod.iam.gserviceaccount.com", "existing cloud identity")

config_path = File.join(root, "k8s/threat-bot/configmap.yaml")
configmap = YAML.safe_load(File.read(config_path))
assert_equal(configmap.dig("metadata", "name"), "ti-bot-config", "existing ConfigMap identity")
config = YAML.safe_load(configmap.fetch("data").fetch("config.yaml"))
assert_equal(config.dig("db", "path"), "/app/data/data.db", "existing database path")
assert_equal(config.dig("publish", "site_url"), "https://feed.craftedsignal.io", "explicit site URL")
assert_equal(config.dig("publish", "repo_slug"), "CraftedSignal/threat-feed", "existing publication destination")
# Encrypted payloads and STIX must go to the object bucket; Git keeps only small
# pointer files. Writing them inline filled the previous repository to
# GitHub's size quota and stopped the feed on 2026-12-11.
assert_equal(config.dig("publish", "object_bucket"), "craftedsignal-prod-threat-feed-bundles", "feed payloads stay out of Git history")
assert_equal(config.dig("publish", "object_prefix"), "objects/sha256", "feed payload object prefix")
# Every publication stores the changed monthly files again. Without a retention
# nothing removes the old copies. A week outlasts every reader of the feed.
assert_equal(config.dig("publish", "object_retention"), "168h", "feed payloads nothing references any more are removed")
assert_equal(config.dig("publish", "branch"), "main", "explicit publication branch")
assert_equal(config.dig("publish", "author_name"), "threat-bot", "canonical commit author")
assert_equal(config.dig("publish", "author_email"), "threat-bot@users.noreply.github.com", "explicit neutral commit email")
assert_equal(config.dig("publish", "feed_public_key"), "b66bb907fac442dc7a58f16f69efb96b27e6d657d6985f04666371324c17afe0", "existing public wrapping key")
assert_equal(config.dig("github", "app_id"), 2898077, "existing App identity")
assert_equal(config.dig("github", "installation_id"), 193173556, "current installation identity")
assert_equal(config.dig("llm", "batch", "bucket"), "craftedsignal-prod-ti-bot-batch", "existing batch bucket")

record = JSON.parse(File.read(File.join(root, "k8s/threat-bot/release-prod.json")))
assert_equal(container["image"], "#{record.fetch('image').fetch('repository')}@#{record.fetch('image').fetch('digest')}", "manifest and record image must agree")
annotations = deployment.dig("metadata", "annotations")
assert_equal(annotations["threat-bot.craftedsignal.io/source-repository"], record.dig("source", "repository"), "source repository provenance")
assert_equal(annotations["threat-bot.craftedsignal.io/source-revision"], record.dig("source", "sha"), "source revision provenance")
abort "image must remain digest-pinned" unless record.dig("image", "digest").match?(/\Asha256:[0-9a-f]{64}\z/)
abort "source must remain a full SHA" unless record.dig("source", "sha").match?(/\A[0-9a-f]{40}\z/)
if record["status"] == "desired-manifest"
  # A configuration PR can legitimately differ from the previous deployment.
  # The release pin helper requires the newly validated candidate's config hash
  # to match exactly before producing the next paired manifest/record commit.
  abort "configuration provenance requires a SHA-256" unless record["config_sha256"].match?(/\A[0-9a-f]{64}\z/)
else
  assert_equal(record["status"], "legacy-current-manifest", "explicit bootstrap provenance state")
end

terraform = File.read(File.join(root, "terraform/environments/prod/threat_bot.tf"))
[
  'resource "google_compute_resource_policy" "ti_bot_data_snapshots"',
  'resource "google_compute_disk_resource_policy_attachment" "ti_bot_data_snapshots"',
  'max_retention_days    = 7',
  'on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"',
  'storage_locations = [var.region]',
  'deletion_policy = "PREVENT"',
].each do |required|
  abort "missing Threat Bot durability Terraform setting: #{required}" unless terraform.include?(required)
end
RUBY
