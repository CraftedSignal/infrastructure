# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"
require "fileutils"
require "json"

class CiIdentityDriftTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def workflow
    YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
  end

  def member(path, resource)
    source = File.read(File.join(ROOT, path))
    source.match(/resource "google_service_account_iam_member" "#{resource}" \{(.*?)\n\}/m)[1].match(/member\s*=\s*"([^"]+)"/)[1]
  end

  def test_only_the_exact_main_workflow_can_impersonate_each_infrastructure_identity
    shared = "terraform/environments/shared/main.tf"
    security = "terraform/modules/security/iam.tf"
    bindings = [
      [shared, "terraform_workload_identity", "deploy-infra.yml"],
      [security, "terraform_workload_identity", "deploy-infra.yml"],
      [shared, "app_image_deploy_workload_identity", "deploy-app.yml"],
      [security, "app_deploy_environment_workload_identity", "deploy-app.yml"],
      [security, "threat_bot_deploy_workload_identity", "deploy-threat-bot.yml"],
      ["terraform/environments/shared/ti_bot_publisher.tf", "threat_bot_publish_workload_identity", "deploy-threat-bot.yml"],
    ]
    bindings.each do |path, resource, allowed|
      binding = member(path, resource)
      assert binding.start_with?("principalSet://iam.googleapis.com/"), resource
      expected = '${var.github_repo}/.github/workflows/' + allowed + '@refs/heads/main'
      assert_equal expected, binding.split("/attribute.workflow_ref/").last, resource
      %w[deploy-infra.yml deploy-app.yml deploy-ti-bot.yml deploy-threat-bot.yml runtime-security.yml].each do |candidate|
        assert_equal candidate == allowed, binding.end_with?("/.github/workflows/#{candidate}@refs/heads/main"), resource
      end
      refute binding.end_with?("@refs/heads/feature")
      block = File.read(File.join(ROOT, path)).match(/resource "google_service_account_iam_member" "#{resource}" \{(.*?)\n\}/m)[1]
      assert_match(/create_before_destroy\s*=\s*true/, block, "Create scoped trust before removing legacy trust")
      if path.start_with?("terraform/environments/shared/")
        assert_includes block, "depends_on = [google_iam_workload_identity_pool_provider.github]"
      end
    end
    source = File.read(File.join(ROOT, shared))
    assert_match(/"attribute.workflow_ref"\s*=\s*"assertion.workflow_ref"/, source)
    assert_match(/"google.subject"\s*=\s*"assertion.sub"/, source)
    # No remaining broad infrastructure subject grant may bypass these bindings.
    Dir[File.join(ROOT, "terraform/{environments/shared,modules/security}/*.tf")].each do |file|
      next if file.end_with?("vpc_service_controls.tf") # perimeter identity is intentionally unchanged
      refute_match(%r{principal://[^"\n]+/subject/repo:\$\{var.github_repo\}:ref:refs/heads/main}, File.read(file), file)
    end
  end

  def test_schedule_cannot_prepare_an_apply_even_with_apply_inputs
    trigger = workflow.fetch("on", workflow[true])
    assert trigger.key?("schedule"), "Full drift checking must run periodically"
    script = workflow.dig("jobs", "prepare", "steps").find { |step| step["id"] == "set-matrix" }.fetch("run")
    Dir.mktmpdir do |directory|
      output = File.join(directory, "outputs")
      _stdout, stderr, status = Open3.capture3({"EVENT_NAME" => "schedule", "REF" => "refs/heads/main", "INPUT_ENV" => "prod", "INPUT_ACTION" => "apply", "GITHUB_OUTPUT" => output}, "bash", "-c", script)
      assert status.success?, stderr
      assert_includes File.read(output), "is_apply=false"
    end
    %w[terraform terraform-prod].each do |id|
      job = workflow.fetch("jobs").fetch(id)
      assert_includes job.fetch("if"), "github.event_name != 'schedule'"
    end
  end

  def test_scheduled_and_post_apply_checks_cover_both_roots_independently
    assert workflow.fetch("jobs").key?("drift"), "Missing independent full drift checks"
    job = workflow.fetch("jobs").fetch("drift")
    assert_equal %w[shared prod], job.dig("strategy", "matrix", "environment")
    assert_equal false, job.dig("strategy", "fail-fast")
    assert_includes job.fetch("if"), "always()"
    assert_includes job.fetch("if"), "github.event_name == 'schedule'"
    assert_includes job.fetch("if"), "needs.prepare.outputs.is_apply == 'true'"
    commands = job.fetch("steps").map { |step| step.fetch("run", "") }.join("\n")
    refute_match(/terraform apply|terraform destroy|-target=|-refresh-only/, commands)
    refute job.fetch("steps").any? { |step| step.fetch("uses", "").include?("upload-artifact") }
    assert_includes commands, "check-terraform-drift.sh"
  end

  def test_operator_access_configuration_is_required_and_validated_before_shared_plan
    helper = File.join(ROOT, ".github/scripts/configure-operator-access.py")
    assert File.file?(helper), "Missing required operator CIDR configuration guard"
    [nil, "", "[]", "not-json", '["not-a-cidr"]', '["0.0.0.0/0"]', '["2001:db8::/64"]'].each do |value|
      Dir.mktmpdir do |directory|
        output = File.join(directory, "env")
        stdout, stderr, status = Open3.capture3({"OPERATOR_ACCESS_CIDRS" => value, "GITHUB_ENV" => output}, "python3", helper)
        refute status.success?
        assert_includes stdout + stderr, "OPERATOR_ACCESS_CIDRS"
        refute File.exist?(output)
      end
    end
    Dir.mktmpdir do |directory|
      output = File.join(directory, "env")
      stdout, stderr, status = Open3.capture3({"OPERATOR_ACCESS_CIDRS" => "[\n  \"192.0.2.42/32\"\n]", "GITHUB_ENV" => output}, "python3", helper)
      assert status.success?, stderr
      refute_includes stdout + stderr, "192.0.2.42"
      assert_equal "TF_VAR_operator_access_cidrs=[\"192.0.2.42/32\"]\n", File.read(output)
    end
    %w[terraform drift].each do |id|
      steps = workflow.dig("jobs", id, "steps")
      guard = steps.find { |step| step.fetch("run", "").include?("configure-operator-access.py") }
      refute_nil guard
      {"private" => "${{ vars.OPERATOR_ACCESS_CIDRS }}", "public" => "${{ secrets.PUBLIC_OPERATOR_ACCESS_CIDRS }}"}.each do |visibility, source|
        configure = steps.find { |step| step["name"] == "Configure #{visibility} confidential Terraform inputs" }
        refute_nil configure
        assert_equal "github.event.repository.private == #{visibility == 'private'}", configure.fetch("if")
        assert_equal source, configure.dig("env", "OPERATOR_ACCESS_CIDRS")
        assert_includes configure.fetch("run"), "configure-confidential-inputs.py"
        assert_operator steps.index(configure), :<, steps.index(guard)
      end
      assert_equal "${{ env.OPERATOR_ACCESS_CIDRS }}", guard.dig("env", "OPERATOR_ACCESS_CIDRS")
      operation = steps.find { |step| step["id"] == "plan" || step.fetch("run", "").include?("check-terraform-drift.sh") }
      assert_operator steps.index(guard), :<, steps.index(operation)
    end
  end

  def test_prod_human_access_audit_runs_after_failed_terraform_without_publishing_policy
    steps = workflow.dig("jobs", "drift", "steps")
    audit = steps.find { |step| step["name"] == "Check standing human production access" }
    refute_nil audit, "Terraform cannot detect re-grants of a deliberately retired IAM member"
    assert_includes audit.fetch("if"), "always()"
    assert_includes audit.fetch("if"), "matrix.environment == 'prod'"
    [false, true].each do |forbidden|
      Dir.mktmpdir do |directory|
        FileUtils.mkdir_p(File.join(directory, "private"))
        policy = {"bindings" => forbidden ? [{"role" => "roles/owner", "members" => ["user:confidential@example.com"]}] : []}.to_json
        executable = File.join(directory, "gcloud")
        File.write(executable, "#!/bin/bash\n[[ \"$*\" == \"projects get-iam-policy test-project --format=json\" ]] || exit 99\nprintf '%s' \"$POLICY\"\nprintf 'PRIVATE_DIAGNOSTIC' >&2\n")
        FileUtils.chmod(0o755, executable)
        env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "PROJECT_ID" => "test-project", "POLICY" => policy, "RUNNER_TEMP" => File.join(directory, "private"), "GITHUB_WORKSPACE" => ROOT}
        stdout, stderr, status = Open3.capture3(env, "bash", "-c", audit.fetch("run"))
        assert_equal !forbidden, status.success?
        refute_match(/PRIVATE_DIAGNOSTIC|confidential@example.com|roles\/owner|bindings/, stdout + stderr)
        assert_empty Dir.children(env.fetch("RUNNER_TEMP"))
      end
    end
  end

  def test_drift_helper_distinguishes_clean_drift_and_errors_without_disclosing_or_leaving_files
    helper = File.join(ROOT, ".github/scripts/check-terraform-drift.sh")
    assert File.file?(helper), "Missing confidential drift helper"
    [0, 2, 1, 99].each do |exit_code|
      Dir.mktmpdir do |directory|
        FileUtils.mkdir_p(File.join(directory, "private"))
        executable = File.join(directory, "terraform")
        File.write(executable, <<~'SH')
          #!/bin/bash
          printf 'SYNTHETIC_CONFIDENTIAL_OUTPUT\n'
          printf 'SYNTHETIC_CONFIDENTIAL_ERROR\n' >&2
          if [ "$1" = plan ]; then
            printf '%s\n' "$@" > "$ARGUMENTS"
            for argument in "$@"; do
              case "$argument" in -out=*) touch "${argument#-out=}" ;; esac
            done
            python3 -c 'import os, pathlib; print("\n".join(format(p.stat().st_mode & 0o777, "o") for p in pathlib.Path(os.environ["RUNNER_TEMP"]).rglob("*") if p.is_file()))' > "$MODES"
            exit "$PLAN_EXIT"
          fi
          exit "${INIT_EXIT:-0}"
        SH
        FileUtils.chmod(0o755, executable)
        args = File.join(directory, "arguments")
        modes = File.join(directory, "modes")
        env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "PLAN_EXIT" => exit_code.to_s, "RUNNER_TEMP" => File.join(directory, "private"), "ARGUMENTS" => args, "MODES" => modes}
        stdout, stderr, status = Open3.capture3(env, "bash", helper, chdir: File.join(ROOT, "terraform/environments/shared"))
        assert_equal(exit_code == 99 ? 1 : exit_code, status.exitstatus, "Terraform exit #{exit_code}")
        assert_match(exit_code == 0 ? /clean/i : exit_code == 2 ? /drift/i : /failed/i, stdout + stderr)
        refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
        assert_empty Dir.children(env.fetch("RUNNER_TEMP"))
        arguments = File.read(args)
        assert_includes arguments, "-detailed-exitcode"
        assert_includes arguments, "-refresh=true"
        refute_match(/-target|-refresh-only|-refresh=false/, arguments)
        assert File.readlines(modes).all? { |mode| mode.strip == "600" }, "Confidential files must be owner-only"
        stdout, stderr, status = Open3.capture3(env.merge("INIT_EXIT" => "1"), "bash", helper, chdir: File.join(ROOT, "terraform/environments/shared"))
        refute status.success?
        refute_match(/SYNTHETIC_CONFIDENTIAL/, stdout + stderr)
        assert_empty Dir.children(env.fetch("RUNNER_TEMP"))
      end
    end
  end
end
