# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "tmpdir"
require "yaml"

class CurrentMainGuardTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  HELPER = File.join(ROOT, ".github/scripts/require-current-main.sh")
  SHA = "a" * 40

  def run_guard(remote: SHA, exit_code: 0, sha: SHA, token: "token")
    assert File.file?(HELPER), "Missing fail-closed current-main check"
    Dir.mktmpdir do |dir|
      gh = File.join(dir, "gh")
      File.write(gh, "#!/bin/sh\nprintf '%s\\n' \"$TEST_REMOTE_SHA\"\nexit \"$TEST_GH_EXIT\"\n")
      File.chmod(0o700, gh)
      env = {"PATH" => "#{dir}:#{ENV.fetch('PATH')}", "GITHUB_REPOSITORY" => "CraftedSignal/infrastructure", "GITHUB_SHA" => sha, "GH_TOKEN" => token, "TEST_REMOTE_SHA" => remote, "TEST_GH_EXIT" => exit_code.to_s}
      _out, _err, status = Open3.capture3(env, "bash", HELPER)
      status.success?
    end
  end

  def test_accepts_current_remote_main
    assert run_guard
  end

  def test_rejects_stale_sha_and_unavailable_or_malformed_remote
    refute run_guard(remote: "b" * 40)
    refute run_guard(exit_code: 1)
    refute run_guard(remote: "garbage")
    refute run_guard(sha: "")
    refute run_guard(token: "")
  end

  def test_all_cloud_jobs_check_before_credentials_and_apply_rechecks_inline
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    jobs = workflow.fetch("jobs")
    %w[terraform terraform-prod drift].each do |name|
      steps = jobs.fetch(name).fetch("steps")
      guard = steps.find { |step| step["name"] == "Require current main" }
      refute_nil guard, "#{name} missing current-main guard"
      assert_equal "${{ github.token }}", guard.dig("env", "GH_TOKEN")
      assert_includes guard.fetch("run"), "require-current-main.sh"
      auth = steps.find { |step| step.fetch("uses", "").start_with?("google-github-actions/auth@") }
      assert_operator steps.index(guard), :<, steps.index(auth)
    end
    %w[terraform terraform-prod].each do |name|
      apply = jobs.fetch(name).fetch("steps").find { |step| step["name"] == "Terraform Apply" }
      assert_equal "${{ github.token }}", apply.dig("env", "GH_TOKEN")
      run = apply.fetch("run")
      assert_includes run, "require-current-main.sh"
      assert_operator run.index("require-current-main.sh"), :<, run.index("apply-terraform-plan.sh")
    end
  end

  def test_migration_and_legacy_iam_removal_recheck_current_main
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    jobs = workflow.fetch("jobs")
    %w[terraform terraform-prod].each do |name|
      step = jobs.fetch(name).fetch("steps").find { |item| item["name"] == "Terraform Init" }
      assert_equal "${{ github.token }}", step.dig("env", "GH_TOKEN")
      lines = step.fetch("run").lines.map(&:strip)
      index = lines.index { |line| line.include?("terraform_init -input=false -migrate-state -force-copy") }
      refute_nil index
      assert_includes lines[index - 1], "require-current-main.sh", "#{name} must check immediately before state migration"
    end
    step = jobs.fetch("terraform").fetch("steps").find { |item| item["name"] == "Verify migrated state" }
    assert_equal "${{ github.token }}", step.dig("env", "GH_TOKEN")
    lines = step.fetch("run").lines.map(&:strip)
    index = lines.index { |line| line.include?("remove-legacy-state-iam.sh") }
    refute_nil index
    assert_includes lines[index - 1], "require-current-main.sh", "legacy IAM removal must check immediately before mutation"
  end
end
