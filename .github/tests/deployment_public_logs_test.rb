# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "tmpdir"
require "open3"
require "fileutils"

class DeploymentPublicLogsTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  def script(workflow, job, name)
    source = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{workflow}.yml")), aliases: true)
    step = source.fetch("jobs").fetch(job).fetch("steps").find { |item| item["name"] == name }
    assert_equal "${{ github.event.repository.private }}", step.fetch("env").fetch("REPOSITORY_PRIVATE")
    step.fetch("run")
  end

  def run_step(workflow, job, step, private_repo, fail_command = nil)
    Dir.mktmpdir do |dir|
      kubectl = File.join(dir, "kubectl")
      File.write(kubectl, <<~'SH')
        #!/bin/bash
        printf '%s\n' "$*" >> "$CALLS"
        printf 'SENSITIVE-POD-DETAIL stdout %s\n' "$*"
        printf 'SENSITIVE-POD-DETAIL stderr %s\n' "$*" >&2
        if [[ -n "$FAIL_COMMAND" && "$*" == *"$FAIL_COMMAND"* ]]; then exit 23; fi
      SH
      FileUtils.chmod(0o755, kubectl)
      summary = File.join(dir, "summary")
      calls = File.join(dir, "calls")
      env = {"PATH" => "#{dir}:#{ENV.fetch('PATH')}", "REPOSITORY_PRIVATE" => private_repo,
             "FAIL_COMMAND" => fail_command.to_s, "GITHUB_STEP_SUMMARY" => summary,
             "CALLS" => calls, "AR_IMAGE_FULL" => "image@sha256:test"}
      out, err, status = Open3.capture3(env, "bash", "-eo", "pipefail", "-c", script(workflow, job, step))
      [out + err + (File.exist?(summary) ? File.read(summary) : ""), status, File.exist?(calls) ? File.readlines(calls) : []]
    end
  end

  def test_public_readiness_emits_no_raw_kubectl_output_and_failures_remain_failures
    [["deploy-app", "deploy-prod", "Verify deployment", ["rollout status deployment/craftedsignal ", "rollout status deployment/craftedsignal-worker", "get pods"]],
     ["deploy-threat-bot", "deploy", "Verify Threat Bot readiness", ["rollout status deployment/ti-bot", "get pods"]]].each do |workflow, job, step, commands|
      output, status, calls = run_step(workflow, job, step, "false")
      assert status.success?, "#{workflow} readiness should succeed"
      refute_includes output, "SENSITIVE-POD-DETAIL"
      assert_equal commands.length, calls.length
      commands.each do |command|
        output, status, = run_step(workflow, job, step, "false", command)
        refute status.success?, "#{workflow} must fail when #{command} fails"
        refute_includes output, "SENSITIVE-POD-DETAIL"
      end
    end
  end

  def test_private_readiness_keeps_diagnostics
    [["deploy-app", "deploy-prod", "Verify deployment"], ["deploy-threat-bot", "deploy", "Verify Threat Bot readiness"]].each do |workflow, job, step|
      output, status, = run_step(workflow, job, step, "true")
      assert status.success?
      assert_includes output, "SENSITIVE-POD-DETAIL"
    end
  end

  def test_public_summary_hides_pod_details_and_propagates_query_failure
    output, status, calls = run_step("deploy-app", "deploy-prod", "Generate Deployment Summary", "false")
    assert status.success?
    assert_equal 1, calls.length
    refute_includes output, "SENSITIVE-POD-DETAIL"
    output, status, = run_step("deploy-app", "deploy-prod", "Generate Deployment Summary", "false", "get pods")
    refute status.success?
    refute_includes output, "SENSITIVE-POD-DETAIL"
  end

  def test_private_summary_keeps_pod_diagnostics_and_query_failures
    output, status, = run_step("deploy-app", "deploy-prod", "Generate Deployment Summary", "true")
    assert status.success?
    assert_includes output, "SENSITIVE-POD-DETAIL"
    _, status, = run_step("deploy-app", "deploy-prod", "Generate Deployment Summary", "true", "get pods")
    refute status.success?
  end
end
