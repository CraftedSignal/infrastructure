# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"
require "json"

class InfrastructureReleaseWorkflowTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def setup
    @workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/ci.yml")), aliases: true)
    @release = @workflow.fetch("jobs")["release"]
  end

  def test_publication_requires_every_source_validation_job
    refute_nil @release, "CI has no infrastructure release publisher"
    assert_equal (@workflow.fetch("jobs").keys - ["release"]).sort, @release.fetch("needs").sort
    refute_includes @release.fetch("if"), "always()", "Failed validation must skip the publisher"
  end

  def test_only_canonical_main_pushes_receive_release_permissions
    refute_nil @release, "CI has no infrastructure release publisher"
    %w[github.repository github.repository_id github.repository_owner_id github.ref github.event_name].zip(
      %w[CraftedSignal/infrastructure 1477651392 217312886 refs/heads/main push]
    ).each do |key, value|
      assert_includes @release.fetch("if"), "#{key} == '#{value}'"
    end
    assert_equal({"contents" => "write", "checks" => "read", "actions" => "write"}, @release.fetch("permissions"))
    refute_match(/secrets\.|id-token|download-artifact|actions\/cache|terraform|google-github-actions/, @release.fetch("steps").to_s)
  end

  def test_release_uses_full_history_at_the_validated_commit_without_persisting_credentials
    refute_nil @release, "CI has no infrastructure release publisher"
    checkout = @release.fetch("steps").find { |step| step.fetch("uses", "").start_with?("actions/checkout@") }
    assert_equal 0, checkout.dig("with", "fetch-depth")
    assert_equal "${{ github.sha }}", checkout.dig("with", "ref")
    assert_equal false, checkout.dig("with", "persist-credentials")
    publisher = @release.fetch("steps").find { |step| step.key?("run") }
    assert_equal "python3 .github/scripts/release-infrastructure.py", publisher.fetch("run")
    assert_equal({"GH_TOKEN" => "${{ github.token }}"}, publisher.fetch("env"))
  end

  def test_main_publication_is_serialized_and_cannot_be_cancelled_by_a_new_push
    refute_nil @release, "CI has no infrastructure release publisher"
    assert_equal "ci-${{ github.event_name }}-${{ github.ref }}", @workflow.dig("concurrency", "group"),
                 "A manual dispatch must not replace a pending main-push publisher"
    assert_equal "${{ github.event_name == 'pull_request' }}", @workflow.dig("concurrency", "cancel-in-progress")
    assert_equal({"group" => "infrastructure-release", "cancel-in-progress" => false, "queue" => "max"}, @release.fetch("concurrency"))
  end

  def test_validated_main_dispatches_only_committed_production_deployments
    steps = @release.fetch("steps")
    publish = steps.index { |step| step["run"] == "python3 .github/scripts/release-infrastructure.py" }
    dispatch = steps.find { |step| step["name"] == "Deploy validated production source" }
    refute_nil dispatch
    assert_operator publish, :<, steps.index(dispatch)
    assert_equal({"GH_TOKEN" => "${{ github.token }}"}, dispatch.fetch("env"))
    run = dispatch.fetch("run")
    assert_operator run.index("require-current-main.sh"), :<, run.index("gh workflow run")
    assert_includes run, 'gh workflow run deploy-infra.yml --repo "$GITHUB_REPOSITORY" --ref main -f environment=prod -f action=apply -f deployment_scope=full -f expected_revision="$GITHUB_SHA"'
    assert_includes run, 'gh workflow run deploy-threat-bot.yml --repo "$GITHUB_REPOSITORY" --ref main -f action=deploy -f expected_revision="$GITHUB_SHA"'
    refute_match(/action=publish|configuration_revision|version=/, run)
  end

  def test_production_queue_preserves_sibling_deployments
    %w[deploy-infra deploy-app deploy-threat-bot deploy-kms-version-cleanup].each do |name|
      doc = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{name}.yml")), aliases: true)
      assert_equal "max", doc.dig("concurrency", "queue"), name
      assert_equal false, doc.dig("concurrency", "cancel-in-progress"), name
    end
    Dir[File.join(ROOT, ".github/workflows/*.yml")].each do |path|
      doc = YAML.safe_load(File.read(path), aliases: true)
      [doc["concurrency"], *doc.fetch("jobs", {}).values.map { |job| job["concurrency"] }].compact.each do |queue|
        next unless queue.is_a?(Hash) && queue.key?("queue")
        assert_equal "max", queue["queue"], path
        assert_equal false, queue["cancel-in-progress"], path
      end
    end
    lint = @workflow.dig("jobs", "regression-tests", "steps").find { |step| step["name"] == "Validate workflow syntax" }
    assert_includes lint.fetch("run"), 'bash .github/scripts/lint-workflows.sh go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12'
    validator = YAML.safe_load(File.read(File.join(ROOT, '.github/workflows/validate-threat-bot.yml')), aliases: true)
    validation = validator.dig('jobs', 'validate', 'steps').find { |step| step['name'] == 'Validate schemas, state identities, and release boundaries' }
    assert_includes validation.fetch('run'), 'bash .github/scripts/lint-workflows.sh "$RUNNER_TEMP/threat-bot-tools/actionlint"'
    wrapper = File.read(File.join(ROOT, '.github/scripts/lint-workflows.sh'))
    assert_includes wrapper, '-ignore \'unexpected key "queue" for "concurrency" section\''
  end

  def test_dispatch_caller_binds_both_workflows_and_rejects_stale_main
    step = @release.fetch("steps").find { |item| item["name"] == "Deploy validated production source" }
    refute_nil step
    Dir.mktmpdir do |dir|
      cli = File.join(dir, "gh")
      File.write(cli, <<~PYTHON)
        #!/usr/bin/env python3
        import json, os, sys
        if sys.argv[1] == 'api':
            print(os.environ['FAKE_MAIN'])
        else:
            with open(os.environ['DISPATCH_RECORD'], 'a') as out:
                out.write(json.dumps(sys.argv[1:]) + '\\n')
      PYTHON
      File.chmod(0700, cli)
      marker = File.join(dir, "dispatch.jsonl")
      revision = "a" * 40
      env = {"PATH" => "#{dir}:#{ENV.fetch('PATH')}", "GITHUB_WORKSPACE" => ROOT,
             "GITHUB_SHA" => revision, "GITHUB_REPOSITORY" => "CraftedSignal/infrastructure",
             "GH_TOKEN" => "fixture", "FAKE_MAIN" => revision, "DISPATCH_RECORD" => marker}
      _out, error, status = Open3.capture3(env, "bash", "-c", step.fetch("run"))
      assert status.success?, error
      commands = File.readlines(marker).map { |line| JSON.parse(line) }
      assert_equal %w[deploy-infra.yml deploy-threat-bot.yml], commands.map { |args| args[2] }
      commands.each { |args| assert_includes args, "expected_revision=#{revision}" }
      File.delete(marker)
      _out, _error, status = Open3.capture3(env.merge("FAKE_MAIN" => "b" * 40), "bash", "-c", step.fetch("run"))
      refute status.success?
      refute File.exist?(marker)
    end
  end
end
