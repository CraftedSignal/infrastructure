# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "json"
require "open3"

class ThreatBotAuthorityTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def test_only_canonical_deployment_authority_remains
    %w[.github/workflows/deploy-ti-bot.yml .github/scripts/ti-pin.py k8s/ti-bot
       k8s/admin/bootstrap-ti-deployer-rbac.sh k8s/rbac/ti-bot-deployer-role.yaml
       k8s/rbac/ti-bot-deployer-rolebinding.yaml].each do |path|
      refute File.exist?(File.join(ROOT, path)), "Retired authority must not remain executable: #{path}"
    end
    deployments = Dir[File.join(ROOT, "k8s/*/deployment.yaml")].select do |path|
      manifest = YAML.safe_load(File.read(path))
      manifest.dig("metadata", "namespace") == "ti-bot" && manifest.dig("metadata", "name") == "ti-bot"
    end
    assert_equal [File.join(ROOT, "k8s/threat-bot/deployment.yaml")], deployments
  end

  def test_retired_workflow_has_no_cloud_impersonation_grants
    %w[terraform/modules/security/iam.tf terraform/environments/shared/ti_bot_publisher.tf].each do |path|
      refute File.read(File.join(ROOT, path)).include?('/.github/workflows/deploy-ti-bot.yml@'), path
    end
  end

  def test_canonical_release_jobs_require_explicit_activation
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-threat-bot.yml")), aliases: true)
    workflow.fetch("jobs").each do |name, job|
      assert_includes job.fetch("if"), "vars.THREAT_BOT_RELEASE_ENABLED == 'true'", "#{name} must require explicit release activation"
      assert_includes job.fetch("if"), "github.ref == 'refs/heads/main'"
      assert_includes job.fetch("if"), "github.event.repository.private == true"
    end
    pin = workflow.dig("jobs", "deploy", "steps").find { |step| step["id"] == "pin" }
    assert_includes pin.fetch("run"), "validate-pin --require-canonical", "Bootstrap intent must never authorize a canonical deployment"
  end

  def test_runtime_scanning_tracks_only_the_canonical_manifest_and_repository
    config = JSON.parse(File.read(File.join(ROOT, "tools/runtime-security/config.json")))
    pins = config.fetch("pins").select { |pin| pin.fetch("repository").end_with?("/threat-bot", "/ti-bot") }
    assert_equal 1, pins.length
    pin = pins.first
    assert_equal 'k8s/threat-bot/deployment.yaml', pin.fetch("source")
    assert pin.fetch("repository").end_with?("/threat-bot")
    assert_equal true, pin.fetch("required")
    assert_empty pin.fetch("repository_aliases", []), "Retired image repositories must not become deployment authority"
  end

  def test_workload_preserves_reviewed_on_demand_scheduling_intent
    canonical = YAML.safe_load(File.read(File.join(ROOT, "k8s/threat-bot/deployment.yaml")))
    assert_equal({"cloud.google.com/compute-class" => "craftedsignal-confidential-sev-ondemand"},
                 canonical.dig("spec", "template", "spec", "nodeSelector"))
  end

  def test_real_canonical_pair_binds_the_pod_version_to_the_reviewed_source
    _output, error, status = Open3.capture3("python3", ".github/scripts/threat-bot-release.py", "validate-pin",
      "--require-canonical", "--require-ghcr", "--manifest", "k8s/threat-bot/deployment.yaml",
      "--record", "k8s/threat-bot/release-prod.json", "--config", "k8s/threat-bot/configmap.yaml", chdir: ROOT)
    assert status.success?, "Canonical deployment requires a valid reviewed release pair: #{error}"
    record = JSON.parse(File.read(File.join(ROOT, "k8s/threat-bot/release-prod.json")))
    canonical = YAML.safe_load(File.read(File.join(ROOT, "k8s/threat-bot/deployment.yaml")))
    assert_equal record.dig("source", "sha"), canonical.dig("spec", "template", "metadata", "labels", "app.kubernetes.io/version")
    assert_equal record.fetch("config_sha256"), canonical.dig("spec", "template", "metadata", "annotations", "threat-bot.craftedsignal.io/config-sha256")
  end

  def test_publisher_cache_is_writable_and_bounded_outside_the_database_claim
    deployment = YAML.safe_load(File.read(File.join(ROOT, "k8s/threat-bot/deployment.yaml")))
    configmap = YAML.safe_load(File.read(File.join(ROOT, "k8s/threat-bot/configmap.yaml")))
    config = YAML.safe_load(configmap.fetch("data").fetch("config.yaml"))
    cache = config.dig("publish", "cache_dir")
    refute_nil cache, "Canonical activation must retain the publisher disk cache configuration"
    container = deployment.dig("spec", "template", "spec", "containers").find { |item| item["name"] == "ti-bot" }
    assert_equal true, container.dig("securityContext", "readOnlyRootFilesystem")
    mount = container.fetch("volumeMounts").find { |item| cache.start_with?(item.fetch("mountPath") + "/") }
    refute_nil mount, "A read-only runtime needs a writable mount for the configured publisher cache"
    refute mount["readOnly"]
    volume = deployment.dig("spec", "template", "spec", "volumes").find { |item| item["name"] == mount["name"] }
    refute volume.key?("persistentVolumeClaim"), "Publisher cache must not share the SQLite claim"
    assert_equal "512Mi", volume.dig("emptyDir", "sizeLimit"), "Bound 384 MiB cached bytes plus atomic-write headroom"
  end
end
