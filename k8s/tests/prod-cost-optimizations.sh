#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
ruby "$repo_root/k8s/tests/temporal-cache-policy.rb"
rendered=$(mktemp)
trap 'rm -f "$rendered"' EXIT

helm template craftedsignal "$repo_root/k8s/charts/craftedsignal" \
  -f "$repo_root/k8s/charts/craftedsignal/values.yaml" \
  -f "$repo_root/k8s/charts/craftedsignal/values-prod.yaml" >"$rendered"

ruby - "$repo_root" "$rendered" <<'RUBY'
require "yaml"

root, rendered_path = ARGV

dependabot = YAML.safe_load(File.read(File.join(root, ".github/dependabot.yml")))
docker_directories = dependabot.fetch("updates")
  .select { |update| update["package-ecosystem"] == "docker" }
  .flat_map { |update| Array(update["directories"] || update["directory"]) }

expected_docker_directories = %w[
  /.github/docker/helm
  /.github/docker/terraform
  /k8s/base
  /k8s/temporal
  /tools/kms-version-cleanup
  /tools/temporal-server
]
expected_docker_directories.each do |directory|
  abort "Dependabot: missing Docker coverage for #{directory}" unless docker_directories.include?(directory)
end

# Fail closed when a third-party image is added to a Dockerfile, Kubernetes
# manifest, or Helm values file without a matching Dependabot Docker directory.
image_files = Dir.glob(
  [".github/docker/**/Dockerfile", "k8s/**/*.{yaml,yml}", "tools/**/Dockerfile"],
  base: root,
)
image_files.each do |relative_path|
  image_lines = File.readlines(File.join(root, relative_path)).map do |line|
    case line
    when /^\s*FROM\s+([^\s]+)/i
      Regexp.last_match(1)
    when /^\s*(?:image|repository):\s*["']?([^\s"']+)/
      Regexp.last_match(1)
    end
  end.compact
  third_party_images = image_lines.reject do |image|
    image == "scratch" || image.start_with?("{{", "europe-west1-docker.pkg.dev/craftedsignal-")
  end
  next if third_party_images.empty?

  manifest_directory = "/#{File.dirname(relative_path)}"
  abort "Dependabot: #{relative_path} has an uncovered third-party image" unless docker_directories.include?(manifest_directory)
end

prod_main = File.read(File.join(root, "terraform/environments/prod/main.tf"))
abort "app Ingress: missing the standard GKE FrontendConfig annotation" unless prod_main.match?(
  /"networking\.gke\.io\/v1beta1\.FrontendConfig"\s*=\s*"craftedsignal-frontend"/,
)
abort "app Ingress: MultiClusterIngress FrontendConfig annotation must not be used" if prod_main.match?(
  /"networking\.gke\.io\/frontend-config"\s*=\s*"craftedsignal-frontend"/,
)
%w[log_connections log_disconnections].each do |flag|
  abort "Cloud SQL: #{flag} must be enabled" unless prod_main.match?(/#{flag}\s*=\s*"on"/)
end

prod_ai_concurrency = prod_main.scan(/max_concurrent\s*=\s*(\d+)/).flatten.map(&:to_i)
abort "production AI concurrency limits: got #{prod_ai_concurrency.inspect}, want [5]" unless prod_ai_concurrency == [5]

security_iam = File.read(File.join(root, "terraform/modules/security/iam.tf"))
%w[app worker].each do |runtime|
  abort "#{runtime} identity: self TokenCreator grant is required for keyless Gmail delegation" unless security_iam.include?(
    %(resource "google_service_account_iam_member" "#{runtime}_self_token_creator"),
  )
end

def documents(path)
  YAML.load_stream(File.read(path)).compact
end

def assert_equal(actual, expected, message)
  return if actual == expected
  abort "#{message}: got #{actual.inspect}, want #{expected.inspect}"
end

def assert_preferred_hostname_spread(spec, message)
  hostname = Array(spec["topologySpreadConstraints"]).find do |constraint|
    constraint["topologyKey"] == "kubernetes.io/hostname"
  end
  abort "#{message}: hostname spread constraint missing" unless hostname
  assert_equal(hostname["whenUnsatisfiable"], "ScheduleAnyway", "#{message}: host spread permits consolidation")
  assert_equal(hostname["minDomains"], nil, "#{message}: no minimum host count")
  # Count only the current revision: old-ReplicaSet pods otherwise let two new
  # replicas land on one node during a rolling update.
  assert_equal(hostname["matchLabelKeys"], ["pod-template-hash"], "#{message}: hostname spread counts only the current revision")
end

# Tolerations must be set explicitly (the ComputeClass toleration Autopilot
# injects anyway) so Helm/kubectl own the list and replace stale entries; a
# leftover gke-spot toleration makes Autopilot cap grace at 25s.
def assert_owned_tolerations(tolerations, compute_class, message)
  abort "#{message}: tolerations not set explicitly" if tolerations.nil?
  assert_equal(tolerations, [{"key" => "cloud.google.com/compute-class", "operator" => "Equal", "value" => compute_class, "effect" => "NoSchedule"}], "#{message}: only the ComputeClass toleration")
end

rendered = documents(rendered_path)
deployments = rendered.select { |doc| doc["kind"] == "Deployment" }.to_h do |doc|
  [doc.dig("metadata", "name"), doc]
end

app = deployments.fetch("craftedsignal")
app_container = app.dig("spec", "template", "spec", "containers").find { |container| container["name"] == "craftedsignal" }
assert_equal(app_container.dig("resources", "requests", "cpu"), "50m", "app CPU request")
assert_equal(app_container.dig("resources", "requests", "memory"), "192Mi", "app memory request")
assert_preferred_hostname_spread(app.dig("spec", "template", "spec"), "app deployment")
assert_owned_tolerations(app.dig("spec", "template", "spec", "tolerations"), "craftedsignal-confidential-sev-ondemand", "app deployment")
app_hostname_spread = app.dig("spec", "template", "spec", "topologySpreadConstraints").find do |constraint|
  constraint["topologyKey"] == "kubernetes.io/hostname"
end
assert_equal(app_hostname_spread["minDomains"], nil, "app deployment permits one host at idle")

worker = deployments.fetch("craftedsignal-worker")
worker_container = worker.dig("spec", "template", "spec", "containers").find { |container| container["name"] == "craftedsignal-worker" }
assert_equal(worker_container.dig("resources", "requests", "cpu"), "50m", "platform worker CPU request")
assert_equal(worker_container.dig("resources", "requests", "memory"), "512Mi", "platform worker memory request")
assert_equal(worker.dig("spec", "template", "spec", "serviceAccountName"), "craftedsignal-worker", "platform worker service account")
worker_config = worker.dig("spec", "template", "spec", "volumes").find { |volume| volume["name"] == "config" }
assert_equal(worker_config.dig("secret", "secretName"), "craftedsignal-worker-config", "platform worker config secret")
app_config = app.dig("spec", "template", "spec", "volumes").find { |volume| volume["name"] == "config" }
assert_equal(app_config.dig("secret", "secretName"), "craftedsignal-config", "platform app config secret")
assert_preferred_hostname_spread(worker.dig("spec", "template", "spec"), "platform worker deployment")
assert_owned_tolerations(worker.dig("spec", "template", "spec", "tolerations"), "craftedsignal-confidential-sev-ondemand", "platform worker deployment")
worker_pdb = rendered.find { |doc| doc["kind"] == "PodDisruptionBudget" && doc.dig("metadata", "name") == "craftedsignal-worker" }
assert_equal(worker_pdb.dig("spec", "minAvailable"), nil, "singleton worker PDB must permit a restart")
assert_equal(worker_pdb.dig("spec", "maxUnavailable"), 1, "singleton worker PDB permits graceful node drain")
assert_equal(worker.dig("spec", "template", "spec", "terminationGracePeriodSeconds"), 45, "platform worker grace exceeds its 30s shutdown context")
# Single replica: the old worker must outlive the HPA's CPU-initialization
# filter on the new one (sample >= Ready + window), measured at Ready+112s.
abort "platform worker minReadySeconds must cover the HPA CPU-initialization delay (>= 150)" unless worker.dig("spec", "minReadySeconds").to_i >= 150

# Migrations run in a pre-upgrade hook Job (not at pod startup, where a slow
# migration fails the startup probe and is killed mid-way).
migrate_job = rendered.find { |doc| doc["kind"] == "Job" && doc.dig("metadata", "name") == "craftedsignal-migrate" }
abort "migrate Job: not rendered with prod values" if migrate_job.nil?
hook_annotations = migrate_job.dig("metadata", "annotations")
assert_equal(hook_annotations["helm.sh/hook"], "pre-install,pre-upgrade", "migrate Job hook")
assert_equal(hook_annotations["helm.sh/hook-weight"], "-5", "migrate Job hook weight")
assert_equal(hook_annotations["helm.sh/hook-delete-policy"], "before-hook-creation,hook-succeeded", "migrate Job hook delete policy")
migrate_pod = migrate_job.dig("spec", "template", "spec")
migrate_container = migrate_pod.fetch("containers").find { |container| container["name"] == "migrate" }
assert_equal(migrate_container["image"], app_container["image"], "migrate Job image matches app Deployment")
assert_equal(migrate_container["args"], ["-config", "/app/config.yml", "-mode", "migrate"], "migrate Job args")
assert_equal(migrate_pod["serviceAccountName"], app.dig("spec", "template", "spec", "serviceAccountName"), "migrate Job service account matches app")
assert_equal(migrate_pod["securityContext"], app.dig("spec", "template", "spec", "securityContext"), "migrate Job pod securityContext matches app")
assert_equal(migrate_container["securityContext"], app_container["securityContext"], "migrate Job container securityContext matches app")
app_env_without_license = app_container["envFrom"].reject { |source| source.dig("secretRef", "name") == "craftedsignal-license" }
assert_equal(migrate_container["envFrom"], app_env_without_license, "migrate Job envFrom matches app without license secret")
assert_equal(migrate_container["env"], app_container["env"], "migrate Job env matches app")
assert_equal(migrate_pod["volumes"], app.dig("spec", "template", "spec", "volumes"), "migrate Job volumes match app")
assert_equal(migrate_container["volumeMounts"], app_container["volumeMounts"], "migrate Job volumeMounts match app")
assert_equal(migrate_pod["nodeSelector"], app.dig("spec", "template", "spec", "nodeSelector"), "migrate Job nodeSelector matches app")
assert_equal(migrate_pod["tolerations"], app.dig("spec", "template", "spec", "tolerations"), "migrate Job tolerations match app")
assert_equal(migrate_pod["restartPolicy"], "Never", "migrate Job restartPolicy")
assert_equal(migrate_job.dig("spec", "backoffLimit"), 1, "migrate Job backoffLimit")
assert_equal(migrate_job.dig("spec", "activeDeadlineSeconds"), 1800, "migrate Job activeDeadlineSeconds")
migrate_component = migrate_job.dig("spec", "template", "metadata", "labels", "app.kubernetes.io/component")
assert_equal(migrate_component, "migrate", "migrate Job pod component label")
# The Service, PDBs, PodMonitoring and HPAs must never select the migrate pod.
migrate_labels = migrate_job.dig("spec", "template", "metadata", "labels")
selectors = rendered.map do |doc|
  selector = case doc["kind"]
             when "Service" then doc.dig("spec", "selector")
             when "PodDisruptionBudget", "PodMonitoring" then doc.dig("spec", "selector", "matchLabels")
             end
  [doc["kind"], doc.dig("metadata", "name"), selector] if selector
end.compact
abort "migrate Job: no selectors rendered" if selectors.empty?
selectors.each do |kind, name, selector|
  abort "#{kind}/#{name} selector #{selector.inspect} matches the migrate Job pod" if selector.all? { |key, value| migrate_labels[key] == value }
end
app_service_selector = rendered.find { |doc| doc["kind"] == "Service" && doc.dig("metadata", "name") == "craftedsignal" }.dig("spec", "selector")
abort "migrate Job component label must differ from the Service selector's" if migrate_component == app_service_selector["app.kubernetes.io/component"]

# Helm waits for hooks within the release timeout even with wait = false, so the
# timeout must outlast the Job's activeDeadlineSeconds.
helm_release_block = prod_main[/resource "helm_release" "craftedsignal" \{.*?\n  values = \[/m] or abort "prod main.tf: craftedsignal helm_release not found"
helm_timeout = helm_release_block[/^\s*timeout\s*=\s*(\d+)/, 1] or abort "prod main.tf: craftedsignal helm_release timeout not found"
abort "craftedsignal helm_release timeout (#{helm_timeout}s) must exceed migrate Job activeDeadlineSeconds (#{migrate_job.dig("spec", "activeDeadlineSeconds")}s)" unless helm_timeout.to_i > migrate_job.dig("spec", "activeDeadlineSeconds")
assert_equal(helm_release_block.match?(/^\s*wait\s*=\s*false/), true, "craftedsignal helm_release keeps wait = false")

temporal_values = YAML.load_file(File.join(root, "k8s/temporal/values-prod.yaml"))
temporal = temporal_values.fetch("server")
base_temporal_values = YAML.load_file(File.join(root, "k8s/temporal/values-base.yaml"))
assert_equal(
  "#{base_temporal_values.dig("server", "image", "repository")}:#{base_temporal_values.dig("server", "image", "tag")}",
  "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/temporal-server:1.32.2-craftedsignal.2@sha256:f78450636a8101fbde587d3e7f814d397f565ed2b0bac00291ff7c045ec731a5",
  "Temporal server image",
)
ADMIN_TOOLS_REF = "temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754"
assert_equal(
  "#{base_temporal_values.dig("admintools", "image", "repository")}:#{base_temporal_values.dig("admintools", "image", "tag")}",
  ADMIN_TOOLS_REF,
  "Temporal admintools image pin",
)
documents(File.join(root, "k8s/temporal/schema-update-job.yaml")).each do |doc|
  Array(doc.dig("spec", "template", "spec", "containers")).each do |c|
    assert_equal(c["image"], ADMIN_TOOLS_REF, "Temporal schema-update-job #{c["name"]} image pin")
  end
end
# Chart 1.5.0 renders server.<component>.podDisruptionBudget into a PDB spec
# verbatim whenever the map is non-empty; it has no `enabled` switch. Only
# real PDB spec fields may appear, and the per-component PDBs must be {} so
# they do not overlap the separately managed component PDBs.
PDB_SPEC_FIELDS = %w[minAvailable maxUnavailable unhealthyPodEvictionPolicy]
%w[frontend history matching worker].each do |component|
  [["prod", temporal_values], ["base", base_temporal_values]].each do |name, values|
    pdb = values.dig("server", component, "podDisruptionBudget")
    next if pdb.nil?
    unknown = pdb.keys - PDB_SPEC_FIELDS
    assert_equal(unknown, [], "Temporal #{name} #{component} podDisruptionBudget has only PDB spec fields")
    assert_equal(pdb, {}, "Temporal #{name} #{component} per-component PDB disabled ({})")
  end
  assert_equal(temporal_values.dig("server", component).key?("podDisruptionBudget"), true, "Temporal prod #{component} podDisruptionBudget set explicitly")
  assert_equal(base_temporal_values.dig(component, "podDisruptionBudget"), nil, "Temporal base has no top-level #{component}.podDisruptionBudget (chart ignores it)")
end
temporal_pdbs = documents(File.join(root, "k8s/temporal/pdb.yaml")).select { |doc| doc["kind"] == "PodDisruptionBudget" }
assert_equal(temporal_pdbs.length, 4, "Temporal needs disjoint component disruption budgets")
%w[frontend history matching worker].each do |component|
  pdb = temporal_pdbs.find { |doc| doc.dig("metadata", "name") == "temporal-#{component}" }
  abort "Temporal #{component} PDB missing" unless pdb
  assert_equal(pdb.dig("spec", "maxUnavailable"), 1, "Temporal #{component} PDB maxUnavailable")
  assert_equal(pdb.dig("spec", "selector", "matchLabels"), {
    "app.kubernetes.io/name" => "temporal", "app.kubernetes.io/instance" => "temporal",
    "app.kubernetes.io/component" => component,
  }, "Temporal #{component} PDB selects only its own component")
end
assert_equal(temporal.dig("securityContext", "runAsNonRoot"), true, "Temporal pod runAsNonRoot")
assert_equal(temporal.dig("securityContext", "seccompProfile", "type"), "RuntimeDefault", "Temporal pod seccomp profile")
{
  "frontend" => ["50m", "128Mi"],
  "history" => ["100m", "384Mi"],
  "matching" => ["50m", "128Mi"],
  "worker" => ["50m", "256Mi"],
}.each do |component, (cpu, memory)|
  values = temporal.fetch(component)
  assert_equal(values.dig("resources", "requests", "cpu"), cpu, "Temporal #{component} CPU request")
  assert_equal(values.dig("resources", "requests", "memory"), memory, "Temporal #{component} memory request")
  assert_equal(values.dig("resources", "requests", "ephemeral-storage"), "256Mi", "Temporal #{component} explicit ephemeral-storage request")
  assert_equal(values.dig("resources", "limits", "ephemeral-storage"), "1Gi", "Temporal #{component} ephemeral-storage cap")
  assert_equal(values.dig("containerSecurityContext", "allowPrivilegeEscalation"), false, "Temporal #{component} privilege escalation")
  assert_equal(values.dig("containerSecurityContext", "readOnlyRootFilesystem"), true, "Temporal #{component} read-only root filesystem")
  assert_equal(values.dig("containerSecurityContext", "capabilities", "drop"), ["ALL"], "Temporal #{component} capabilities")
  assert_equal(values.dig("deploymentStrategy", "rollingUpdate", "maxUnavailable"), 0, "Temporal #{component} max unavailable")
  assert_equal(values.dig("deploymentStrategy", "rollingUpdate", "maxSurge"), 1, "Temporal #{component} max surge")
  assert_preferred_hostname_spread(values, "Temporal #{component}")
end
assert_owned_tolerations(temporal_values.dig("server", "tolerations"), "craftedsignal-confidential-sev-ondemand", "Temporal server")
assert_equal(temporal_values.dig("admintools", "nodeSelector", "cloud.google.com/compute-class"), "craftedsignal-confidential-sev-ondemand", "Temporal schema job shares the existing on-demand pool")

%w[schema test].each do |component|
  component_values = temporal_values.fetch(component)
  resources = component_values.fetch("resources")
  assert_equal(resources.dig("requests", "cpu"), "25m", "Temporal #{component} CPU request")
  assert_equal(resources.dig("requests", "memory"), "64Mi", "Temporal #{component} memory request")
  assert_equal(resources.dig("limits", "cpu"), "100m", "Temporal #{component} CPU limit")
  assert_equal(resources.dig("limits", "memory"), "128Mi", "Temporal #{component} memory limit")
end
schema_values = temporal_values.fetch("schema")
assert_equal(schema_values.dig("securityContext", "runAsNonRoot"), true, "Temporal schema pod runAsNonRoot")
assert_equal(schema_values.dig("securityContext", "seccompProfile", "type"), "RuntimeDefault", "Temporal schema pod seccomp")
assert_equal(schema_values.dig("containerSecurityContext", "allowPrivilegeEscalation"), false, "Temporal schema privilege escalation")
assert_equal(schema_values.dig("containerSecurityContext", "readOnlyRootFilesystem"), true, "Temporal schema read-only root filesystem")
assert_equal(schema_values.dig("containerSecurityContext", "capabilities", "drop"), ["ALL"], "Temporal schema capabilities")

proxy = documents(File.join(root, "k8s/temporal/cloudsql-proxy.yaml")).find do |doc|
  doc["kind"] == "Deployment" && doc.dig("metadata", "name") == "cloudsql-proxy"
end
proxy_service_account = documents(File.join(root, "k8s/temporal/cloudsql-proxy.yaml")).find do |doc|
  doc["kind"] == "ServiceAccount" && doc.dig("metadata", "name") == "cloudsql-proxy"
end
assert_equal(proxy_service_account["automountServiceAccountToken"], false, "Cloud SQL proxy service-account token mount")
assert_equal(proxy.dig("spec", "template", "spec", "automountServiceAccountToken"), false, "Cloud SQL proxy pod token mount")
assert_equal(proxy.dig("spec", "strategy", "rollingUpdate", "maxSurge"), 1, "Cloud SQL proxy max surge")
assert_equal(proxy.dig("spec", "strategy", "rollingUpdate", "maxUnavailable"), 0, "Cloud SQL proxy max unavailable")
proxy_container = proxy.dig("spec", "template", "spec", "containers").find { |container| container["name"] == "cloud-sql-proxy" }
assert_equal(proxy_container.dig("resources", "requests", "cpu"), "25m", "Cloud SQL proxy CPU request")
assert_equal(proxy_container.dig("resources", "requests", "memory"), "64Mi", "Cloud SQL proxy memory request")
assert_equal(proxy_container.dig("resources", "requests", "ephemeral-storage"), "256Mi", "Cloud SQL proxy explicit ephemeral-storage request")
assert_equal(proxy_container.dig("resources", "limits", "ephemeral-storage"), "1Gi", "Cloud SQL proxy ephemeral-storage cap")
assert_preferred_hostname_spread(proxy.dig("spec", "template", "spec"), "Cloud SQL proxy")
assert_owned_tolerations(proxy.dig("spec", "template", "spec", "tolerations"), "craftedsignal-confidential-sev-ondemand", "Cloud SQL proxy")

ti_bot = documents(File.join(root, "k8s/threat-bot/deployment.yaml")).find do |doc|
  doc["kind"] == "Deployment" && doc.dig("metadata", "name") == "ti-bot"
end
ti_bot_service_account = documents(File.join(root, "k8s/threat-bot/serviceaccount.yaml")).find do |doc|
  doc["kind"] == "ServiceAccount" && doc.dig("metadata", "name") == "ti-bot"
end
ti_bot_namespace = documents(File.join(root, "k8s/threat-bot/namespace.yaml")).find do |doc|
  doc["kind"] == "Namespace" && doc.dig("metadata", "name") == "ti-bot"
end
ti_container = ti_bot.dig("spec", "template", "spec", "containers").find { |container| container["name"] == "ti-bot" }

# CPU and memory fit on one confidential node, but its 30 GB boot disk exposes
# only 7.82 GiB of allocatable ephemeral storage (measured 2026-11-15). Missing
# Temporal/proxy requests defaulted to 1 GiB each and reserved 11.75 GiB across
# the idle workloads. Keep room below that ceiling for a rolling-update surge.
def storage_bytes(quantity)
  match = /\A(\d+)(Ki|Mi|Gi)\z/.match(quantity.to_s)
  abort "unsupported ephemeral-storage quantity: #{quantity.inspect}" unless match
  match[1].to_i * {"Ki" => 1024, "Mi" => 1024**2, "Gi" => 1024**3}.fetch(match[2])
end

minimum_replicas = rendered.select { |doc| doc["kind"] == "HorizontalPodAutoscaler" }.to_h do |hpa|
  [hpa.dig("spec", "scaleTargetRef", "name"), hpa.dig("spec", "minReplicas") || 1]
end
idle_ephemeral_bytes = [app, worker, proxy].sum do |deployment|
  replicas = minimum_replicas.fetch(deployment.dig("metadata", "name")) { deployment.dig("spec", "replicas") || 1 }
  replicas * deployment.dig("spec", "template", "spec", "containers").sum do |container|
    storage_bytes(container.dig("resources", "requests", "ephemeral-storage") || "1Gi")
  end
end
idle_ephemeral_bytes += %w[frontend history matching worker].sum do |component|
  temporal.fetch(component).fetch("replicaCount") * storage_bytes(temporal.dig(component, "resources", "requests", "ephemeral-storage") || "1Gi")
end
ti_limit_range = documents(File.join(root, "k8s/threat-bot/limitrange.yaml")).find { |doc| doc["kind"] == "LimitRange" }
ti_storage_default = ti_limit_range.dig("spec", "limits").find { |limit| limit["type"] == "Container" }.dig("defaultRequest", "ephemeral-storage")
idle_ephemeral_bytes += ti_bot.dig("spec", "replicas") * storage_bytes(ti_container.dig("resources", "requests", "ephemeral-storage") || ti_storage_default)
abort "idle workload ephemeral-storage reservations exceed 7 GiB; one-node consolidation needs surge headroom" if idle_ephemeral_bytes > 7 * 1024**3

abort "TI-Bot image must be pinned to an Artifact Registry digest" unless
  %r{\Aeurope-west1-docker\.pkg\.dev/craftedsignal-shared/craftedsignal/threat-bot@sha256:[0-9a-f]{64}\z}.match?(ti_container["image"])
assert_equal(ti_bot_service_account["automountServiceAccountToken"], false, "TI-Bot service-account token mount")
assert_equal(ti_bot.dig("spec", "template", "spec", "automountServiceAccountToken"), false, "TI-Bot pod token mount")
%w[enforce audit warn].each do |mode|
  assert_equal(ti_bot_namespace.dig("metadata", "labels", "pod-security.kubernetes.io/#{mode}"), "restricted", "TI-Bot #{mode} Pod Security policy")
end
assert_equal(ti_container.dig("resources", "requests", "cpu"), "50m", "TI-Bot CPU request")
assert_equal(ti_container.dig("resources", "requests", "memory"), "384Mi", "TI-Bot memory request")
assert_equal(ti_container.dig("resources", "limits", "memory"), "1Gi", "TI-Bot memory limit")
assert_equal(ti_bot.dig("spec", "template", "spec", "nodeSelector", "cloud.google.com/compute-class"), "craftedsignal-confidential-sev-ondemand", "TI-Bot shares the reliable compute pool")
publisher_cache_mount = ti_container.fetch("volumeMounts").find { |entry| entry["name"] == "publisher-cache" }
assert_equal(publisher_cache_mount && publisher_cache_mount["mountPath"], "/app/cache", "publisher cache has a dedicated mount")
publisher_cache_volume = ti_bot.dig("spec", "template", "spec", "volumes").find { |entry| entry["name"] == "publisher-cache" }
publisher_volume_bytes = storage_bytes(publisher_cache_volume && publisher_cache_volume.dig("emptyDir", "sizeLimit"))
# The publisher retains a 384 MiB working set and permits a 100 MiB feed
# object. Its atomic replacement needs both on disk before the rename.
abort "publisher cache volume cannot hold its working set and an atomic download" if publisher_volume_bytes < (384 + 100) * 1024**2
abort "publisher cache volume exceeds its production disk budget" if publisher_volume_bytes > 512 * 1024**2
gomemlimit = ti_container.fetch("env").find { |entry| entry["name"] == "GOMEMLIMIT" }
assert_equal(gomemlimit["value"], "384MiB", "TI-Bot GOMEMLIMIT")

ti_configmap = documents(File.join(root, "k8s/threat-bot/configmap.yaml")).find do |doc|
  doc["kind"] == "ConfigMap" && doc.dig("metadata", "name") == "ti-bot-config"
end
ti_config = YAML.safe_load(ti_configmap.dig("data", "config.yaml"))
assert_equal(ti_config.dig("publish", "cache_dir"), "/app/cache/publisher", "publisher cache stays off the database PVC")
assert_equal(
  ti_config.dig("sources", "databreaches", "enabled"),
  false,
  "TI-Bot DataBreaches source disabled while its feed is unavailable",
)
assert_equal(ti_config.dig("pipeline", "source_signal_thresholds"), {
  "crowdstrike" => 1,
  "hackread" => 2,
}, "TI-Bot source signal thresholds")
assert_equal(ti_config.dig("pipeline", "adaptive_polling"), {
  "crowdstrike" => "12h",
  "hackread" => "24h",
}, "TI-Bot adaptive polling ceilings")

pod_monitors = rendered.select { |doc| doc["kind"] == "PodMonitoring" }.to_h do |doc|
  [doc.dig("metadata", "name"), doc]
end
%w[craftedsignal craftedsignal-worker].each do |name|
  endpoint = pod_monitors.fetch(name).dig("spec", "endpoints", 0)
  assert_equal(endpoint["interval"], "60s", "#{name} scrape interval")
  drops = Array(endpoint["metricRelabeling"]).select { |rule| rule["action"] == "drop" }
  abort "#{name}: missing metric drop rule" if drops.empty?
  patterns = drops.map { |rule| Regexp.new(rule["regex"].to_s) }
  %w[
    temporal_request_latency_attempt_seconds
    temporal_request_attempt
    temporal_activity_succeed_endtoend_latency_seconds
    temporal_workflow_task_execution_latency_seconds
    temporal_workflow_task_replay_latency_seconds
    temporal_sticky_cache_size
  ].each do |metric|
    abort "#{name}: drop regex does not cover #{metric}" unless patterns.any? { |pattern| pattern.match?(metric) }
  end
  %w[
    temporal_request_latency_seconds
    temporal_activity_execution_latency_seconds
    temporal_workflow_endtoend_latency_seconds
  ].each do |metric|
    abort "#{name}: canonical metric #{metric} is accidentally dropped" if patterns.any? { |pattern| pattern.match?(metric) }
  end
end
RUBY
