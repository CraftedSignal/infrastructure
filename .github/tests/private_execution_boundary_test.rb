# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "json"
require "open3"
require "tmpdir"
require "fileutils"

class PrivateExecutionBoundaryTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def workflow(name)
    YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{name}.yml")), aliases: true)
  end

  def test_every_credentialed_job_has_a_visibility_boundary_before_checkout
    Dir[File.join(ROOT, ".github/workflows/*.yml")].each do |file|
      document = YAML.safe_load(File.read(file), aliases: true)
      document.fetch("jobs").each do |name, job|
        permissions = job.fetch("permissions", document.fetch("permissions", {}))
        privileged = permissions.values.include?("write") || job.to_s.match?(/\$\{\{[^}]*\bsecrets(?:\.|\[)/)
        next unless privileged || File.basename(file).start_with?("deploy-") && name != "validate-pin"
        condition = job.fetch("if", "").delete_prefix("${{").delete_suffix("}}").strip.gsub(/\s+/, " ")
        if %w[deploy-infra.yml deploy-app.yml deploy-threat-bot.yml deploy-kms-version-cleanup.yml cloudsql-backup-check.yml runtime-security.yml].include?(File.basename(file))
          assert_match(/\Agithub\.event\.repository\.private == false && /, condition,
                       "#{file}/#{name}: public visibility must guard the whole job")
        else
          assert_match(/\Agithub\.event\.repository\.private == true && \(.+\)\z/, condition,
                       "#{file}/#{name}: private visibility must guard the whole job")
        end
      end
    end
  end

  def test_terraform_never_publishes_plans_state_or_outputs_in_logs_summaries_or_comments
    jobs = workflow("deploy-infra").fetch("jobs")
    %w[terraform terraform-prod].each do |name|
      steps = jobs.fetch(name).fetch("steps")
      combined = steps.map { |step| step.fetch("run", "") }.join("\n")
      safe_plan_show = 'terraform show -json "$TF_PLAN_FILE" > "$TF_PLAN_JSON_FILE" 2> "$TF_PLAN_SHOW_LOG"'
      assert_equal 1, combined.scan(safe_plan_show).length
      refute_match(/terraform (?:show|output)/, combined.sub(safe_plan_show, ""))
      safety_id = name == "terraform-prod" ? "production_plan_safety" : "shared_plan_safety"
      safety = steps.find { |step| step["id"] == safety_id }.fetch("run")
      scope = name == "terraform-prod" ? "" : " --scope shared"
      assert_includes safety, "python3 \"$GITHUB_WORKSPACE/.github/scripts/check-production-plan.py\"#{scope} < \"$TF_PLAN_JSON_FILE\""
      cleanup = steps.find { |step| step["name"] == "Remove confidential runner-local files" }.fetch("run")
      assert_includes cleanup, '"$TF_PLAN_JSON_FILE" "$TF_PLAN_SHOW_LOG"'
      refute_match(/\btee\b|cat (?:plan|drift)|console\.log|printenv/, combined)
      refute steps.any? { |step| step.fetch("uses", "").match?(%r{upload-artifact|github-script}) }, "No plan artifacts or PR comments"
      assert_includes combined, 'umask 077'
      assert_includes combined, '"$TF_PLAN_FILE"'
      assert_includes combined, '"$TF_PLAN_LOG"'
      setup = steps.find { |step| step["name"] == "Configure confidential plan paths" }.fetch("run")
      assert_includes setup, "TF_PLAN_FILE=$RUNNER_TEMP/#{name == 'terraform' ? 'shared' : 'prod'}.tfplan"
      assert_includes setup, '>> "$GITHUB_ENV"'
    end
  end

  def test_terraform_init_does_not_publish_provider_diagnostics
    %w[terraform terraform-prod].each do |name|
      script = workflow("deploy-infra").fetch("jobs").fetch(name).fetch("steps").find { |step| step["id"] == "init" }.fetch("run")
      Dir.mktmpdir do |directory|
        executable = File.join(directory, "terraform")
        File.write(executable, "#!/bin/sh\nprintf 'SYNTHETIC_CONFIDENTIAL_INIT\\n'\nprintf 'SYNTHETIC_CONFIDENTIAL_ERROR\\n' >&2\nexit \"${FAKE_TF_EXIT:-0}\"\n")
        FileUtils.chmod(0o755, executable)
        [0, 1].each do |exit_code|
          env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "RUNNER_TEMP" => directory,
                 "STATE_ACTION" => "plan", "TERRAFORM_SCOPE" => "shared", "MIGRATE_SCOPE" => "",
                 "FAKE_TF_EXIT" => exit_code.to_s}
          stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
          assert_equal exit_code.zero?, status.success?
          refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
        end
      end
    end
  end

  def test_terraform_validate_does_not_publish_provider_diagnostics
    %w[terraform terraform-prod].each do |name|
      script = workflow("deploy-infra").fetch("jobs").fetch(name).fetch("steps").find { |step| step["id"] == "validate" }.fetch("run")
      Dir.mktmpdir do |directory|
        executable = File.join(directory, "terraform")
        File.write(executable, "#!/bin/sh\nprintf 'SYNTHETIC_CONFIDENTIAL_VALIDATE\\n'\nprintf 'SYNTHETIC_CONFIDENTIAL_ERROR\\n' >&2\nexit \"${FAKE_TF_EXIT:-0}\"\n")
        FileUtils.chmod(0o755, executable)
        [0, 1].each do |exit_code|
          env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "RUNNER_TEMP" => directory,
                 "FAKE_TF_EXIT" => exit_code.to_s}
          stdout, stderr, result = Open3.capture3(env, "bash", "-c", script)
          assert_equal exit_code.zero?, result.success?
          refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
        end
      end
    end
  end

  def test_shared_full_plan_errors_fail_closed_without_diagnostics
    script = workflow("deploy-infra").fetch("jobs").fetch("terraform").fetch("steps").find { |step| step["id"] == "plan" }.fetch("run")
    Dir.mktmpdir do |directory|
      executable = File.join(directory, "terraform")
      File.write(executable, "#!/bin/sh\nprintf 'SYNTHETIC_CONFIDENTIAL_ERROR\\n' >&2\nexit 99\n")
      FileUtils.chmod(0o755, executable)
      env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}",
             "TF_PLAN_FILE" => File.join(directory, "shared.tfplan"),
             "TF_PLAN_LOG" => File.join(directory, "shared-plan.log")}
      stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
      refute status.success?
      refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
    end
  end

  def test_plan_commands_capture_confidential_output_on_both_success_and_failure
    jobs = workflow("deploy-infra").fetch("jobs")
    %w[terraform terraform-prod].each do |name|
      script = jobs.fetch(name).fetch("steps").find { |step| step["id"] == "plan" }.fetch("run")
      Dir.mktmpdir do |directory|
        executable = File.join(directory, "terraform")
        File.write(executable, "#!/bin/bash\nprintf 'SYNTHETIC_CONFIDENTIAL_PLAN\\n'\nprintf 'SYNTHETIC_CONFIDENTIAL_ERROR\\n' >&2\nexit \"${FAKE_TF_EXIT:-0}\"\n")
        FileUtils.chmod(0o755, executable)
        [0, 1].each do |exit_code|
          log = File.join(directory, "plan.log")
          env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "FAKE_TF_EXIT" => exit_code.to_s,
                 "TF_PLAN_FILE" => File.join(directory, "plan.tfplan"), "TF_PLAN_LOG" => log,
                 "RUNNER_TEMP" => directory}
          stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
          assert_equal exit_code.zero?, status.success?
          refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
          assert_includes File.read(log), "SYNTHETIC_CONFIDENTIAL_PLAN"
          assert_equal 0o600, File.stat(log).mode & 0o777
        end
      end
    end
  end

  def test_plan_inspection_keeps_plan_data_and_errors_private
    Dir.mktmpdir do |directory|
      executable = File.join(directory, "terraform")
      File.write(executable, <<~'SH')
        #!/bin/bash
        printf '%s\n' '{"resource_changes":[],"confidential":"SYNTHETIC_CONFIDENTIAL_PLAN"}'
        printf '%s\n' 'SYNTHETIC_CONFIDENTIAL_ERROR' >&2
        exit "${FAKE_TF_EXIT:-0}"
      SH
      FileUtils.chmod(0o755, executable)

      {"terraform" => "shared_plan_safety", "terraform-prod" => "production_plan_safety"}.each do |job, safety_id|
        steps = workflow("deploy-infra").fetch("jobs").fetch(job).fetch("steps")
        script = steps.find { |step| step["id"] == safety_id }.fetch("run")
        [0, 1].each do |exit_code|
          plan_json = File.join(directory, "#{job}-plan.json")
          show_log = File.join(directory, "#{job}-plan-show.log")
          env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "GITHUB_WORKSPACE" => ROOT,
                 "TF_PLAN_FILE" => File.join(directory, "prod.tfplan"),
                 "TF_PLAN_JSON_FILE" => plan_json, "TF_PLAN_SHOW_LOG" => show_log,
                 "FAKE_TF_EXIT" => exit_code.to_s}
          stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)

          assert_equal exit_code.zero?, status.success?
          refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
          assert_includes File.read(plan_json), "SYNTHETIC_CONFIDENTIAL_PLAN"
          assert_includes File.read(show_log), "SYNTHETIC_CONFIDENTIAL_ERROR"
          assert_equal 0o600, File.stat(plan_json).mode & 0o777
          assert_equal 0o600, File.stat(show_log).mode & 0o777
        end
      end
    end
  end
end
