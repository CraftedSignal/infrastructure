# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"

class ThreatBotReleaseWorkflowTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def workflow
    YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-threat-bot.yml")), aliases: true)
  end

  def test_publish_and_deploy_are_separate_main_only_read_only_operations
    document = workflow
    inputs = (document["on"] || document[true]).fetch("workflow_dispatch").fetch("inputs")
    assert_equal %w[publish deploy], inputs.fetch("action").fetch("options")
    assert_equal "publish", inputs.fetch("action").fetch("default")
    assert_equal false, inputs.fetch("version").fetch("required")
    {"mirror" => "publish", "deploy" => "deploy"}.each do |name, action|
      job = document.fetch("jobs").fetch(name)
      assert_includes job.fetch("if"), "github.ref == 'refs/heads/main'"
      assert_includes job.fetch("if"), "inputs.action == '#{action}'"
      assert_equal({"contents" => "read", "id-token" => "write"}, job.fetch("permissions"))
      refute_match(/git (?:push|commit|pull)|perl -pi/, job.to_s)
    end
    refute document.fetch("jobs").fetch("deploy").key?("needs"), "Deploy must consume the reviewed pin rather than a fresh publication"
  end

  def test_deploy_validates_committed_digest_and_scans_before_attesting
    steps = workflow.fetch("jobs").fetch("deploy").fetch("steps")
    validate = steps.find { |step| step["id"] == "pin" }
    refute_nil validate
    assert_includes validate.fetch("run"), 'python3 .github/scripts/threat-bot-release.py validate-pin'
    assert_includes validate.fetch("run"), '--require-canonical'
    assert_includes validate.fetch("run"), '--require-ghcr'
    assert_includes validate.fetch("run"), 'test -z "$REQUESTED_VERSION"'
    assert_equal "${{ inputs.version }}", validate.dig("env", "REQUESTED_VERSION")
    scan = steps.find { |step| step["uses"] == "./.github/actions/scan-image" }
    assert_equal "${{ steps.pin.outputs.digest_image }}", scan.dig("with", "image-ref")
    attestation = steps.find { |step| step["name"] == "Create Binary Authorization attestation" }
    assert_equal "${{ steps.pin.outputs.digest_image }}", attestation.dig("env", "ARTIFACT_URL")
    apply = steps.find { |step| step["name"] == "Apply committed manifests" }
    assert_includes apply.fetch("run"), 'git diff --exit-code -- k8s/threat-bot/'
    %w[configmap deployment pvc serviceaccount].each do |name|
      assert_includes apply.fetch("run"), "-f k8s/threat-bot/#{name}.yaml"
    end
    refute_match(/-f k8s\/threat-bot\/(?:namespace|storageclass)\.yaml|-f k8s\/threat-bot\/\s*$/, apply.fetch("run"))
    assert_operator steps.index(validate), :<, steps.index(scan)
    assert_operator steps.index(scan), :<, steps.index(attestation)
    assert_operator steps.index(attestation), :<, steps.index(apply)
    refute_match(/CraftedSignal\/ti-bot|merge-base|rev-parse|docker\/build-push-action|needs\.mirror/, steps.to_s)
  end

  def test_publish_identity_and_source_credential_are_scoped_separately_from_terraform
    steps = workflow.fetch("jobs").fetch("mirror").fetch("steps")
    auth = steps.find { |step| step["name"] == "Authenticate to Google Cloud" }
    assert_equal "sa-ti-publish@craftedsignal-shared.iam.gserviceaccount.com", auth.dig("with", "service_account")
    validation = workflow.fetch("jobs").fetch("validate-release")
    assert_equal({"contents" => "read"}, validation.fetch("permissions"))
    source = validation.fetch("steps").find { |step| step["name"] == "Checkout public release history for ancestry verification only" }
    assert_equal "CraftedSignal/threat-bot", source.dig("with", "repository")
    refute source.fetch("with").key?("token")
    assert_equal false, source.dig("with", "persist-credentials")
    refute_match(/secrets\.|id-token|ERROR_RESOLVER_GITHUB_TOKEN|TI_BOT_SOURCE_READ_TOKEN/, validation.to_s)
    refute_match(/docker\/build-push-action|repository.*CraftedSignal\/threat-bot/, steps.to_s)
  end

  def test_deploy_uses_the_exact_namespaced_deploy_identity_without_secret_fallback
    steps = workflow.fetch("jobs").fetch("deploy").fetch("steps")
    auth = steps.find { |step| step["name"] == "Authenticate to Google Cloud" }
    assert_equal "sa-deploy-prod@craftedsignal-prod.iam.gserviceaccount.com", auth.dig("with", "service_account")
    refute_includes steps.to_s, "GCP_SERVICE_ACCOUNT_PROD"
  end

  def test_deploy_uses_explicit_project_without_setup_gcloud_config_set
    steps = workflow.fetch("jobs").fetch("deploy").fetch("steps")
    setup = steps.find { |step| step["name"] == "Set up Cloud SDK" }
    assert_equal "google-github-actions/setup-gcloud@aa5489c8933f4cc7a4f7d45035b3b1440c9c10db", setup.fetch("uses")
    refute setup.fetch("with").key?("project_id"), "setup-gcloud runs gcloud config set when project_id is provided"
    attestation = steps.find { |step| step["name"] == "Create Binary Authorization attestation" }
    assert_equal "${{ secrets.GCP_PROJECT_ID_PROD }}", attestation.dig("env", "PROJECT_ID")
    assert_equal 2, attestation.fetch("run").scan('--project "${PROJECT_ID}"').length
    credentials = steps.find { |step| step["name"] == "Get GKE credentials" }
    assert_equal "${{ secrets.GCP_PROJECT_ID_PROD }}", credentials.dig("with", "project_id")
  end

  def test_publish_proposes_a_reviewable_artifact_without_deploying
    steps = workflow.fetch("jobs").fetch("mirror").fetch("steps")
    assert_includes workflow.dig("jobs", "validate-release", "steps").to_s, 'merge-base --is-ancestor'
    refute steps.any? { |step| step["name"] == "Checkout threat-feed dependency" }
    proposal = steps.find { |step| step["name"] == "Prepare reviewed pin proposal" }
    refute proposal.fetch("env").key?("DEPENDENCY_SHA")
    assert_includes proposal.fetch("run"), '--candidate "$RUNNER_TEMP/candidate/candidate.json"'
    refute_match(/kubectl|binauthz|git (?:push|commit)/, steps.to_s)
    proposal = steps.find { |step| step["name"] == "Prepare reviewed pin proposal" }
    assert_includes proposal.fetch("run"), 'threat-bot-release.py propose'
    artifact = steps.find { |step| step.fetch("uses", "").start_with?("actions/upload-artifact@") }
    assert_equal "${{ runner.temp }}/threat-bot-release-proposal/", artifact.dig("with", "path")
    assert_equal 3, artifact.dig("with", "retention-days")
  end

  def test_reviewed_configuration_is_inert_sealed_data_and_never_a_deploy_override
    document = workflow
    inputs = (document["on"] || document[true]).dig("workflow_dispatch", "inputs")
    assert_equal false, inputs.dig("configuration_revision", "required")
    validation = document.dig("jobs", "validate-release", "steps")
    stage = validation.find { |step| step["id"] == "configuration" }
    assert_equal "${{ inputs.configuration_revision }}", stage.dig("env", "CONFIGURATION_REVISION")
    assert_includes stage.fetch("run"), 'stage-configuration --configuration-revision "$CONFIGURATION_REVISION"'
    refute_includes stage.to_s, "checkout"
    offline = validation.find { |step| step["name"] == "Smoke-test the released image and production configuration offline" }
    assert_includes offline.fetch("run"), '"$RUNNER_TEMP/threat-bot-configmap.yaml"'
    assert_includes offline.fetch("run"), "--network none --read-only --cap-drop ALL"
    assert_includes offline.fetch("run"), "target=/app/config.yaml,readonly"
    seal = validation.find { |step| step["id"] == "bundle" }
    assert_equal "${{ steps.configuration.outputs.revision }}", seal.dig("env", "CONFIGURATION_REVISION")
    assert_includes seal.fetch("run"), '--configuration-revision "$CONFIGURATION_REVISION"'
    assert_includes seal.fetch("run"), '--config "$RUNNER_TEMP/threat-bot-configmap.yaml"'
    mirror = document.dig("jobs", "mirror", "steps")
    verify = mirror.find { |step| step["name"] == "Verify sealed candidate before cloud authentication" }
    auth = mirror.find { |step| step["name"] == "Authenticate to Google Cloud" }
    assert_operator mirror.index(verify), :<, mirror.index(auth)
    proposal = mirror.find { |step| step["name"] == "Prepare reviewed pin proposal" }
    assert_includes proposal.fetch("run"), '--config "$RUNNER_TEMP/candidate/configmap.yaml" --current-config k8s/threat-bot/configmap.yaml'
    deploy = document.dig("jobs", "deploy", "steps").find { |step| step["id"] == "pin" }
    assert_includes deploy.fetch("run"), 'test -z "$CONFIGURATION_REVISION"'
    assert_includes deploy.fetch("run"), 'validate-pin --require-canonical --require-ghcr'
  end

  def test_configuration_extraction_rejects_additional_resources_before_image_execution
    step = workflow.dig("jobs", "validate-release", "steps").find do |item|
      item["name"] == "Smoke-test the released image and production configuration offline"
    end
    command = step.fetch("run").lines.find { |line| line.start_with?("ruby -ryaml ") }
    refute_nil command
    config = {"apiVersion" => "v1", "kind" => "ConfigMap", "metadata" => {"name" => "ti-bot-config", "namespace" => "ti-bot"},
              "data" => {"config.yaml" => "pipeline:\n  auto_publish: false\n"}}
    Dir.mktmpdir do |directory|
      path = File.join(directory, "threat-bot-configmap.yaml")
      File.write(path, YAML.dump(config))
      _output, error, status = Open3.capture3({"RUNNER_TEMP" => directory}, "bash", "-c", command)
      assert status.success?, error
      assert_equal config.fetch("data").fetch("config.yaml"), File.read(File.join(directory, "threat-bot-prod.yaml"))
      File.write(path, YAML.dump(config) + YAML.dump({"apiVersion" => "v1", "kind" => "Secret"}))
      _output, error, status = Open3.capture3({"RUNNER_TEMP" => directory}, "bash", "-c", command)
      refute status.success?
      assert_includes error, "Expected one ConfigMap document"
    end
  end
end
