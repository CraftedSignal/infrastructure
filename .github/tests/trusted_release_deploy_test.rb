# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"
require "fileutils"

class TrustedReleaseDeployTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def workflow(name)
    YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{name}.yml")), aliases: true)
  end

  def test_only_unprivileged_pin_validation_runs_on_pull_requests
    jobs = workflow("deploy-app").fetch("jobs")
    validation = jobs.fetch("validate-pin")
    assert_equal({ "contents" => "read" }, validation.fetch("permissions"))
    refute_match(/secrets\.|google-github-actions\/auth|id-token/, validation.to_s)
    %w[prepare mirror deploy-prod].each do |name|
      assert_includes jobs.fetch(name).fetch("if"), "github.ref == 'refs/heads/main'"
    end
  end

  def test_chart_local_release_record_triggers_both_validation_and_deployment
    document = workflow("deploy-app")
    triggers = document.fetch("on", document[true])
    %w[push pull_request].each do |event|
      assert_equal ["k8s/charts/craftedsignal/release-prod.json"], triggers.fetch(event).fetch("paths")
    end
    source = File.read(File.join(ROOT, ".github/scripts/platform-pin.py"))
    assert_includes source, "default='k8s/charts/craftedsignal/release-prod.json'"
    refute_includes source, "deployments/"
  end

  def test_infrastructure_and_ti_jobs_mutate_only_from_the_trusted_main_sha
    {"deploy-infra" => %w[prepare terraform terraform-prod], "deploy-threat-bot" => %w[mirror deploy]}.each do |name, job_names|
      jobs = workflow(name).fetch("jobs")
      job_names.each do |job_name|
        job = jobs.fetch(job_name)
        assert_includes job.fetch("if"), "github.ref == 'refs/heads/main'"
        job.fetch("steps").each do |step|
          next unless step.fetch("uses", "").start_with?("actions/checkout@")
          next if step.dig("with", "repository")
          assert_equal "${{ github.sha }}", step.dig("with", "ref")
        end
      end
    end
  end

  def test_wif_jobs_keep_the_main_ref_subject_without_environment_override
    %w[deploy-app deploy-infra deploy-threat-bot].each do |name|
      workflow(name).fetch("jobs").each do |job_name, job|
        next unless job.dig("permissions", "id-token") == "write"
        refute job.key?("environment"), "#{name}/#{job_name} must use the main-ref WIF subject"
        assert_includes job.fetch("if"), "github.ref == 'refs/heads/main'"
      end
    end
  end

  def test_production_resolver_uses_the_committed_digest_without_consulting_a_tag
    script = workflow("deploy-app").dig("jobs", "mirror", "steps").find { |step| step["id"] == "resolve-image" }.fetch("run")
    Dir.mktmpdir do |directory|
      docker = File.join(directory, "docker")
      File.write(docker, "#!/bin/sh\nexit 91\n")
      FileUtils.chmod(0o755, docker)
      output = File.join(directory, "outputs")
      digest = "sha256:#{'a' * 64}"
      env = {"DEPLOY_ENVIRONMENT" => "prod", "PINNED_DIGEST" => digest,
             "VERSION" => "1.2.3", "AR_REGISTRY" => "europe-west1-docker.pkg.dev",
             "AR_IMAGE" => "craftedsignal-shared/craftedsignal/app", "GITHUB_OUTPUT" => output,
             "PATH" => "#{directory}:#{ENV.fetch('PATH')}"}
      _stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
      assert status.success?, stderr
      assert_includes File.read(output), "image_digest=#{digest}\n"
      assert_includes File.read(output), "ar_digest_image=europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/app@#{digest}\n"
      File.delete(output)
      _stdout, _stderr, status = Open3.capture3(env.merge("PINNED_DIGEST" => "latest"), "bash", "-c", script)
      refute status.success?
      refute File.exist?(output)
    end
  end

  def test_ti_version_rejects_shell_and_output_injection_before_checkout
    script = workflow("deploy-threat-bot").dig("jobs", "validate-release", "steps").find { |step| step["id"] == "source" }.fetch("run")
    Dir.mktmpdir do |directory|
      output = File.join(directory, "outputs")
      ["$(id)", "v0.1.0\nref=evil", "--detach", "../main", "", "v01.2.3", "v1.2.3-rc.1", "latest", "1.2.3"].each do |version|
        _stdout, _stderr, status = Open3.capture3({"VERSION" => version, "GITHUB_OUTPUT" => output}, "bash", "-c", script)
        refute status.success?, version
        refute File.exist?(output)
      end
      _stdout, stderr, status = Open3.capture3({"VERSION" => "v0.1.0", "GITHUB_OUTPUT" => output}, "bash", "-c", script)
      assert status.success?, stderr
      assert_equal "ref=v0.1.0\n", File.read(output)
    end
  end

  def test_release_tag_must_resolve_to_a_main_ancestor
    with_ti_source_history do |directory, git, commits|
      git.call("tag", "v0.1.0", commits.fetch(:minimum))
      git.call("tag", "v0.1.1", commits.fetch(:current))
      git.call("tag", "v9.0.0", commits.fetch(:unmerged))
      %w[v0.1.0 v0.1.1].each do |version|
        _stdout, stderr, status = run_ti_checkout(directory, version)
        assert status.success?, stderr
        assert_equal commits.fetch(:current), git.call("rev-parse", "HEAD"), "verification must not execute or check out release source"
      end
      %w[v9.0.0 v2.0.0].each do |version|
        _stdout, _stderr, status = run_ti_checkout(directory, version)
        refute status.success?
      end
    end
  end

  def test_terraform_dispatch_rejects_invalid_matrix_values
    script = workflow("deploy-infra").dig("jobs", "prepare", "steps").first.fetch("run")
    Dir.mktmpdir do |directory|
      output = File.join(directory, "outputs")
      env = {"EVENT_NAME" => "workflow_dispatch", "REF" => "refs/heads/main", "INPUT_ENV" => "prod", "INPUT_ACTION" => "apply",
             "STATE_AUDIT_PREPARED" => "true", "STATE_BUCKET_PERMISSION_ALERT_VERIFIED" => "true",
             "SHARED_STATE_MIGRATED" => "true",
             "PROD_STATE_MIGRATED" => "true", "REMOVE_SHARED_STORAGE_ADMIN" => "false",
             "GITHUB_OUTPUT" => output}
      _stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
      assert status.success?, stderr
      assert_includes File.read(output), 'environments=["shared"]'
      assert_includes File.read(output), "has_prod=true"
      File.delete(output)
      _stdout, _stderr, status = Open3.capture3(env.merge("INPUT_ENV" => "prod\nis_apply=true"), "bash", "-c", script)
      refute status.success?
      refute File.exist?(output)
    end
  end

  private

  def run_ti_checkout(directory, source)
    step = workflow("deploy-threat-bot").dig("jobs", "validate-release", "steps").find { |entry| entry["name"] == "Resolve and require main ancestry" }
    Open3.capture3({"SOURCE_REF" => source,
                   "GITHUB_OUTPUT" => File.join(directory, "checkout-output")},
                  "bash", "-c", step.fetch("run"), chdir: directory)
  end

  def with_ti_source_history
    Dir.mktmpdir do |directory|
      repository = File.join(directory, "threat-bot")
      stdout, stderr, status = Open3.capture3("git", "init", "--quiet", "--initial-branch=main", repository)
      assert status.success?, "#{stdout}#{stderr}"
      git = lambda do |*arguments|
        stdout, stderr, status = Open3.capture3("git", "-C", repository, *arguments)
        assert status.success?, "#{arguments.inspect}: #{stderr}"
        stdout.strip
      end
      git.call("config", "user.name", "Workflow fixture")
      git.call("config", "user.email", "workflow-fixture@example.invalid")
      commits = {}
      [:before, :minimum, :current].each do |name|
        git.call("commit", "--quiet", "--allow-empty", "-m", name.to_s)
        commits[name] = git.call("rev-parse", "HEAD")
      end
      git.call("update-ref", "refs/remotes/origin/main", commits.fetch(:current))
      git.call("checkout", "--quiet", "--detach", commits.fetch(:minimum))
      git.call("commit", "--quiet", "--allow-empty", "-m", "unmerged")
      commits[:unmerged] = git.call("rev-parse", "HEAD")
      git.call("checkout", "--quiet", "main")
      yield directory, git, commits
    end
  end
end
