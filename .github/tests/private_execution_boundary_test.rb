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

  def test_shared_terraform_requires_explicit_cutover_trust_before_cloud_authentication
    jobs = workflow("deploy-infra").fetch("jobs")
    %w[terraform drift].each do |name|
      job = jobs.fetch(name)
      assert_equal "${{ vars.INFRASTRUCTURE_REBUILD_CUTOVER_ENABLED == 'true' }}", job.fetch("env").fetch("TF_VAR_infrastructure_rebuild_cutover_enabled")
      steps = job.fetch("steps")
      gate = steps.index { |step| step["name"] == "Require repository cutover trust" }
      auth = steps.index { |step| step["name"] == "Authenticate to Google Cloud" }
      refute_nil gate
      refute_nil auth
      assert_operator gate, :<, auth
      assert_equal "matrix.environment == 'shared'", steps[gate].fetch("if")
      assert_includes steps[gate].fetch("run"), "[[ \"$CUTOVER_ENABLED\" != 'true' ]]"
    end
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
          expected = "(github.event.repository.private == true || (github.event.repository.private == false && vars.PUBLIC_INFRA_EXECUTION_ENABLED == 'true' && vars.PUBLIC_IDENTITY_PREPARED == 'true' && vars.PUBLIC_IDENTITY_ENABLED == 'true')) && "
          assert condition.start_with?(expected), "#{file}/#{name}: the complete job must require private visibility or explicit public opt-in"
          assert_includes condition, "github.repository_id == '1477651392'"
          assert_includes condition, "github.repository_owner_id == '217312886'"
          assert_includes condition, "github.ref == 'refs/heads/main'"
        elsif File.basename(file) == "ci.yml" && name == "release"
          ["github.repository == 'CraftedSignal/infrastructure'", "github.repository_id == '1477651392'",
           "github.repository_owner_id == '217312886'", "github.ref == 'refs/heads/main'",
           "github.event_name == 'push'"].each { |guard| assert_includes condition, guard }
          assert_equal({"contents" => "write", "checks" => "read", "actions" => "write"}, permissions)
          refute_match(/secrets\.|id-token/, job.to_s)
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
      assert_equal 2, combined.scan(safe_plan_show).length
      refute_match(/terraform (?:show|output)/, combined.gsub(safe_plan_show, ""))
      safety_id = name == "terraform-prod" ? "production_plan_safety" : "shared_plan_safety"
      safety = steps.find { |step| step["id"] == safety_id }.fetch("run")
      scope = name == "terraform-prod" ? "" : " --scope shared"
      assert_includes safety, "python3 \"$GITHUB_WORKSPACE/.github/scripts/check-production-plan.py\"#{scope} < \"$TF_PLAN_JSON_FILE\""
      cleanup_step = steps.find { |step| step["name"] == "Remove confidential runner-local files" }
      assert_equal "always()", cleanup_step.fetch("if")
      cleanup = cleanup_step.fetch("run")
      safe_summary = 'python3 "$GITHUB_WORKSPACE/.github/scripts/public-plan-summary.py" < "$TF_PLAN_JSON_FILE" | tee -a "$GITHUB_STEP_SUMMARY"'
      assert_equal 1, combined.scan(safe_summary).length
      refute_match(/\btee\b|cat (?:plan|drift)|console\.log|printenv/, combined.gsub(safe_summary, ""))
      uploads = steps.select { |step| step.fetch("uses", "").include?("upload-artifact") }
      assert_empty uploads, "Terraform plans must never be published as GitHub artifacts"
      refute_match(/export-private-plan|PRIVATE_PLAN_EXPORT|encrypted plan/, combined)
      refute steps.any? { |step| step.fetch("uses", "").include?("github-script") }, "No PR comments"
      assert_includes combined, 'umask 077'
      assert_includes combined, '"$TF_PLAN_FILE"'
      assert_includes combined, '"$TF_PLAN_LOG"'
      setup = steps.find { |step| step["name"] == "Configure confidential plan paths" }.fetch("run")
      assert_includes setup, "TF_PLAN_FILE=$RUNNER_TEMP/#{name == 'terraform' ? 'shared' : 'prod'}.tfplan"
      assert_includes setup, '>> "$GITHUB_ENV"'
      Dir.mktmpdir do |directory|
        scope = name == "terraform" ? "shared" : "prod"
        files = ["#{scope}.tfplan", "#{scope}-plan.log", "#{scope}-plan-stderr.log", "#{scope}-plan.json", "#{scope}-plan-show.log", "#{scope}-apply.log", "#{scope}-apply-json.TEST", "#{scope}-apply-stderr.TEST", "private-plan-#{scope}.json.gpg"]
        files.concat(%w[prod-drift.tfplan prod-drift.log]) if scope == "prod"
        files.each { |file| File.write(File.join(directory, file), "SYNTHETIC_CONFIDENTIAL") }
        keep = File.join(directory, "unrelated")
        File.write(keep, "keep")
        stdout, stderr, status = Open3.capture3({"RUNNER_TEMP" => directory}, "bash", "-u", "-c", cleanup)
        assert status.success?, "cleanup must succeed even if earlier setup did not set TF_PLAN_*"
        assert_equal "", stdout + stderr
        files.each { |file| refute File.exist?(File.join(directory, file)), file }
        assert File.exist?(keep)
      end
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

  def test_plan_commands_classify_safely_preserve_exit_and_remove_logs
    jobs = workflow("deploy-infra").fetch("jobs")
    %w[terraform terraform-prod].each do |name|
      steps = jobs.fetch(name).fetch("steps")
      script = steps.find { |step| step["id"] == "plan" }.fetch("run")
      status_step = steps.find { |step| step["name"] == "Check Plan Status" }
      assert_includes status_step.fetch("env").fetch("PLAN_EXIT_CODE"), "steps.plan.outputs.exit_code"
      assert_includes status_step.fetch("run"), 'exit "$PLAN_EXIT_CODE"'
      [0, 1, 42].each do |exit_code|
        _, _, status = Open3.capture3({"PLAN_EXIT_CODE" => exit_code.to_s}, "bash", "-c", status_step.fetch("run"))
        assert_equal exit_code, status.exitstatus
      end
      Dir.mktmpdir do |directory|
        executable = File.join(directory, "terraform")
        File.write(executable, <<~'SH')
          #!/bin/bash
          ruby -e 'File.write(ENV.fetch("MODE_FILE"), [ENV.fetch("TF_PLAN_LOG"), ENV.fetch("TF_PLAN_STDERR_LOG")].map { |p| (File.stat(p).mode & 0777).to_s(8) }.join(","))'
          printf '%s\n' '{"type":"diagnostic","diagnostic":{"severity":"error","summary":"googleapi: Error 403","detail":"Permission \"secretmanager.secrets.get\" denied SYNTHETIC_CONFIDENTIAL_PLAN"}}'
          printf '%s\n' 'SYNTHETIC_CONFIDENTIAL_ERROR context deadline exceeded' >&2
          exit "$FAKE_TF_EXIT"
        SH
        FileUtils.chmod(0o755, executable)
        [0, 1, 42].each do |exit_code|
          log = File.join(directory, "plan.jsonl")
          error_log = File.join(directory, "plan.stderr")
          output = File.join(directory, "github-output")
          env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "FAKE_TF_EXIT" => exit_code.to_s,
                 "TF_PLAN_FILE" => File.join(directory, "plan.tfplan"), "TF_PLAN_LOG" => log,
                 "TF_PLAN_STDERR_LOG" => error_log, "GITHUB_OUTPUT" => output,
                 "GITHUB_WORKSPACE" => ROOT, "RUNNER_TEMP" => directory,
                 "MODE_FILE" => File.join(directory, "modes")}
          stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
          assert_equal exit_code, status.exitstatus
          refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
          refute File.exist?(log), "JSON diagnostics must be removed after the step"
          refute File.exist?(error_log), "stderr diagnostics must be removed after the step"
          assert_equal "600,600", File.read(env.fetch("MODE_FILE"))
          assert_includes File.read(output), "exit_code=#{exit_code}\n"
          if exit_code.zero?
            assert_equal "", stdout
          else
            report = JSON.parse(stdout)
            assert_equal exit_code, report.fetch("exit_code")
            assert_equal 1, report.fetch("diagnostic_categories").fetch("permission_denied")
            assert_equal ["secretmanager.secrets.get"], report.fetch("allowlisted_permissions")
            assert_equal ["timeout"], report.fetch("stderr_hints")
          end
        end
      end
    end
  end

  def test_plan_exit_survives_classifier_failure
    %w[terraform terraform-prod].each do |name|
      script = workflow("deploy-infra").fetch("jobs").fetch(name).fetch("steps").find { |step| step["id"] == "plan" }.fetch("run")
      Dir.mktmpdir do |directory|
        {"terraform" => "#!/bin/sh\nprintf 'PRIVATE-PLAN'\nprintf 'PRIVATE-ERROR' >&2\nexit 42\n",
         "python3" => "#!/bin/sh\nexit 73\n"}.each do |file, content|
          File.write(File.join(directory, file), content)
          FileUtils.chmod(0o755, File.join(directory, file))
        end
        log = File.join(directory, "plan.log")
        error_log = File.join(directory, "plan.stderr")
        env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "TF_PLAN_FILE" => File.join(directory, "plan.tfplan"),
               "TF_PLAN_LOG" => log, "TF_PLAN_STDERR_LOG" => error_log,
               "GITHUB_OUTPUT" => File.join(directory, "github-output"), "GITHUB_WORKSPACE" => ROOT}
        stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
        assert_equal 42, status.exitstatus
        refute_match(/PRIVATE-(PLAN|ERROR)/, stdout + stderr)
        refute File.exist?(log)
        refute File.exist?(error_log)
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
