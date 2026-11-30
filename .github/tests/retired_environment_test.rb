# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"
require "fileutils"

class RetiredEnvironmentTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def workflow(name)
    YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{name}.yml")), aliases: true)
  end

  def dispatch_environment(name)
    data = workflow(name)
    (data["on"] || data[true]).fetch("workflow_dispatch").fetch("inputs").fetch("environment")
  end

  def run_matrix(environment, action, audit: "true", permission_alert: "true", shared: "true", prod: "true", remove_admin: "false")
    script = workflow("deploy-infra").dig("jobs", "prepare", "steps").first.fetch("run")
    Dir.mktmpdir do |directory|
      output = File.join(directory, "outputs")
      env = {
        "EVENT_NAME" => "workflow_dispatch",
        "REF" => "refs/heads/main",
        "INPUT_ENV" => environment,
        "INPUT_ACTION" => action,
        "STATE_AUDIT_PREPARED" => audit,
        "STATE_BUCKET_PERMISSION_ALERT_VERIFIED" => permission_alert,
        "SHARED_STATE_MIGRATED" => shared,
        "PROD_STATE_MIGRATED" => prod,
        "REMOVE_SHARED_STORAGE_ADMIN" => remove_admin,
        "GITHUB_OUTPUT" => output
      }
      stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
      [stdout + stderr, status, File.exist?(output) ? File.read(output) : nil]
    end
  end

  def test_dispatch_exposes_only_active_environments
    application = dispatch_environment("deploy-app")
    assert_equal ["prod"], application.fetch("options")
    assert_equal "prod", application.fetch("default")
    infrastructure = dispatch_environment("deploy-infra")
    assert_equal %w[shared prod], infrastructure.fetch("options")
    assert_includes infrastructure.fetch("options"), infrastructure.fetch("default")
    actions = (workflow("deploy-infra")["on"] || workflow("deploy-infra")[true]).fetch("workflow_dispatch").fetch("inputs").fetch("action")
    assert_equal %w[plan apply prepare-state-migration migrate-state], actions.fetch("options")
  end

  def test_terraform_rejects_retired_environment_before_writing_outputs
    %w[plan apply].each do |action|
      output, status, matrix = run_matrix("demo", action)
      refute status.success?, "retired environment cannot dispatch #{action}"
      assert_nil matrix, "invalid environment must fail before emitting a deployment matrix"
    end
    %w[shared prod].each do |environment|
      _output, status, matrix = run_matrix(environment, "plan")
      assert status.success?
      assert_includes matrix, 'environments=["shared"]'
    end
  end

  def test_normal_terraform_actions_are_blocked_until_auditing_and_both_migrations_are_marked
    output, status, matrix = run_matrix("shared", "apply", audit: "true", shared: "true", prod: "false")

    refute status.success?
    assert_includes output, "backend migration markers"
    assert_nil matrix
  end

  def test_prepare_and_migration_actions_enforce_safe_order
    output, status, matrix = run_matrix("shared", "prepare-state-migration", audit: "", shared: "", prod: "")
    assert status.success?, output
    assert_includes matrix, "is_prepare_state_migration=true"
    assert_includes matrix, "is_apply=true"

    output, status, matrix = run_matrix("shared", "migrate-state", audit: "", shared: "", prod: "")
    refute status.success?
    assert_includes output, "both state-bucket alerts"
    assert_nil matrix

    output, status, matrix = run_matrix("shared", "migrate-state", audit: "true", permission_alert: "false", shared: "false", prod: "false")
    refute status.success?
    assert_includes output, "both state-bucket alerts"
    assert_nil matrix

    _output, status, matrix = run_matrix("shared", "migrate-state", audit: "true", shared: "false", prod: "false")
    assert status.success?
    assert_includes matrix, "migrate_scope=shared"

    _output, status, matrix = run_matrix("prod", "migrate-state", audit: "true", shared: "true", prod: "false")
    assert status.success?
    assert_includes matrix, "migrate_scope=prod"
    assert_includes matrix, "has_prod=true"
  end

  def test_version_sync_works_without_a_retired_terraform_directory
    Dir.mktmpdir do |directory|
      FileUtils.mkdir_p(File.join(directory, ".github/scripts"))
      FileUtils.cp_r(File.join(ROOT, ".github/docker"), File.join(directory, ".github"))
      FileUtils.cp_r(File.join(ROOT, ".github/workflows"), File.join(directory, ".github"))
      FileUtils.cp(File.join(ROOT, ".github/scripts/sync-versions.sh"), File.join(directory, ".github/scripts"))
      _stdout, stderr, status = Open3.capture3("git", "init", "--quiet", directory)
      assert status.success?, stderr
      _stdout, stderr, status = Open3.capture3("bash", ".github/scripts/sync-versions.sh", chdir: directory)
      assert status.success?, stderr
      assert_empty stderr, "version sync must reference only existing inputs and targets"
    end
  end
end
