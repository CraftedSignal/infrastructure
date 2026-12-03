# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "tmpdir"
require "open3"
require "fileutils"
require "time"

class PublicCloudDiagnosticsTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  def script(workflow, job, name)
    source = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{workflow}.yml")), aliases: true)
    step = source.fetch("jobs").fetch(job).fetch("steps").find { |item| item["name"] == name }
    assert_equal "${{ github.event.repository.private }}", step.fetch("env").fetch("REPOSITORY_PRIVATE")
    step.fetch("run")
  end

  def run_step(workflow, job, step, private_repo, fail_command = "", existing = "")
    Dir.mktmpdir do |dir|
      executable = File.join(dir, "gcloud")
      File.write(executable, <<~'SH')
        #!/bin/bash
        printf '%s\n' "$*" >> "$CALLS"
        if [[ -n "$FAIL_COMMAND" && "$*" == *"$FAIL_COMMAND"* ]]; then
          echo SENSITIVE-CLOUD-DIAGNOSTIC >&2
          exit 23
        fi
        case "$*" in
          *'attestations list'*) printf '%s' "$EXISTING"; echo SENSITIVE-CLOUD-DIAGNOSTIC >&2 ;;
          *'attestations sign-and-create'*) echo SENSITIVE-CLOUD-DIAGNOSTIC; echo SENSITIVE-CLOUD-DIAGNOSTIC >&2 ;;
          *'projects describe'*) echo 1234; echo SENSITIVE-CLOUD-DIAGNOSTIC >&2 ;;
          *'storage buckets describe'*) echo '{"projectNumber":"1234"}'; echo SENSITIVE-CLOUD-DIAGNOSTIC >&2 ;;
          *'sql backups list'*) printf '[{"type":"AUTOMATED","status":"SUCCESSFUL","endTime":"%s"}]' "$BACKUP_TIME" ;;
          *'logging write'*) echo SENSITIVE-CLOUD-DIAGNOSTIC; echo SENSITIVE-CLOUD-DIAGNOSTIC >&2 ;;
          *) exit 99 ;;
        esac
      SH
      FileUtils.chmod(0o755, executable)
      sleep = File.join(dir, "sleep")
      File.write(sleep, "#!/bin/bash\nprintf 'sleep %s\\n' \"$*\" >> \"$CALLS\"\n[[ \"$FAIL_COMMAND\" != sleep ]]\n")
      FileUtils.chmod(0o755, sleep)
      calls = File.join(dir, "calls")
      env = {"PATH" => "#{dir}:#{ENV.fetch('PATH')}", "REPOSITORY_PRIVATE" => private_repo,
             "FAIL_COMMAND" => fail_command, "EXISTING" => existing, "PROJECT_ID" => "example",
             "ENVIRONMENT_NAME" => "prod", "GKE_REGION" => "region", "AR_DIGEST_IMAGE" => "image",
             "ARTIFACT_URL" => "image", "RUNNER_TEMP" => dir, "GITHUB_WORKSPACE" => ROOT,
             "CALLS" => calls, "BACKUP_TIME" => Time.now.utc.iso8601}
      out, err, status = Open3.capture3(env, "bash", "-eo", "pipefail", "-c", script(workflow, job, step))
      [out + err, status, File.exist?(calls) ? File.readlines(calls) : []]
    end
  end

  def test_public_attestation_hides_existing_and_creation_output_and_fails_closed
    [["deploy-app", "deploy-prod"], ["deploy-threat-bot", "deploy"]].each do |workflow, job|
      ["", "SENSITIVE-CLOUD-DIAGNOSTIC-existing-id"].each do |existing|
        output, status, = run_step(workflow, job, "Create Binary Authorization attestation", "false", "", existing)
        assert status.success?
        refute_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
      end
      ["attestations list", "attestations sign-and-create"].each do |cmd|
        output, status, = run_step(workflow, job, "Create Binary Authorization attestation", "false", cmd)
        refute status.success?
        refute_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
      end
      output, status, = run_step(workflow, job, "Create Binary Authorization attestation", "true")
      assert status.success?
      assert_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
    end
  end

  def test_threat_bot_waits_only_after_successful_new_attestation
    %w[true false].each do |private_repo|
      _, status, calls = run_step("deploy-threat-bot", "deploy", "Create Binary Authorization attestation", private_repo)
      assert status.success?
      assert_equal 3, calls.length
      assert_includes calls[0], "attestations list"
      assert_includes calls[1], "attestations sign-and-create"
      assert_equal "sleep 30\n", calls[2]

      _, status, calls = run_step("deploy-threat-bot", "deploy", "Create Binary Authorization attestation", private_repo, "", "existing")
      assert status.success?
      assert_equal 1, calls.length
      refute calls.any? { |call| call.start_with?("sleep ") }

      ["attestations list", "attestations sign-and-create"].each do |failure|
        _, status, calls = run_step("deploy-threat-bot", "deploy", "Create Binary Authorization attestation", private_repo, failure)
        refute status.success?
        refute calls.any? { |call| call.start_with?("sleep ") }
      end
      _, status, calls = run_step("deploy-threat-bot", "deploy", "Create Binary Authorization attestation", private_repo, "sleep")
      refute status.success?
      assert_equal "sleep 30\n", calls.last
    end
  end

  def test_public_bucket_checks_hide_errors_and_propagate_failures
    [["terraform", "Verify shared state bucket project ownership"], ["terraform-prod", "Verify production state bucket project ownership"]].each do |job, step|
      output, status, calls = run_step("deploy-infra", job, step, "false")
      assert status.success?
      assert_equal 2, calls.length
      refute_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
      ["projects describe", "storage buckets describe"].each do |cmd|
        output, status, = run_step("deploy-infra", job, step, "false", cmd)
        refute status.success?
        refute_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
      end
      output, status, = run_step("deploy-infra", job, step, "true")
      assert status.success?
      assert_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
    end
  end

  def test_public_backup_logging_hides_provider_output_and_failure_is_fatal
    step = "Check and record automated backup freshness"
    output, status, = run_step("cloudsql-backup-check", "check-production-backups", step, "false")
    assert status.success?
    refute_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
    output, status, = run_step("cloudsql-backup-check", "check-production-backups", step, "false", "logging write")
    refute status.success?
    refute_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
    output, status, = run_step("cloudsql-backup-check", "check-production-backups", step, "true")
    assert status.success?
    assert_includes output, "SENSITIVE-CLOUD-DIAGNOSTIC"
  end
end
