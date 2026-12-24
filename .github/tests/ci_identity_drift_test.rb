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

  HUMAN_ACCESS_CONFIG = "terraform/environments/prod/human_access.tf"
  AUDIT_OPERATOR = "operator@reserved.example"
  AUDIT_PRIVATE = /PRIVATE_DIAGNOSTIC|reserved\.example|roles\/|bindings/
  STAGE_ONE_WARNING = /::warning::.*stage 1/

  # Runs the real audit step against a fake gcloud. config: the Terraform
  # source the audit reads (nil removes the file); gcloud_exit: status of the
  # fake gcloud after it printed the policy.
  def human_access_audit(bindings, config:, operator: AUDIT_OPERATOR, gcloud_exit: 0, policy: nil)
    audit = workflow.dig("jobs", "drift", "steps").find { |step| step["name"] == "Check standing human production access" }
    Dir.mktmpdir do |directory|
      workspace = File.join(directory, "workspace")
      FileUtils.mkdir_p([File.join(directory, "private"), File.join(workspace, "scripts"), File.join(workspace, File.dirname(HUMAN_ACCESS_CONFIG))])
      FileUtils.cp(File.join(ROOT, "scripts/check-human-prod-access.py"), File.join(workspace, "scripts"))
      File.write(File.join(workspace, HUMAN_ACCESS_CONFIG), config) unless config.nil?
      executable = File.join(directory, "gcloud")
      File.write(executable, "#!/bin/bash\n[[ \"$*\" == \"projects get-iam-policy test-project --format=json\" ]] || exit 99\nprintf '%s' \"$POLICY\"\nprintf 'PRIVATE_DIAGNOSTIC' >&2\nexit \"$GCLOUD_EXIT\"\n")
      FileUtils.chmod(0o755, executable)
      env = {"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "PROJECT_ID" => "test-project", "GCLOUD_EXIT" => gcloud_exit.to_s,
             "POLICY" => policy || {"bindings" => bindings}.to_json, "RUNNER_TEMP" => File.join(directory, "private"), "GITHUB_WORKSPACE" => workspace}
      audit.fetch("env").each_key { |name| env[name] ||= "" }
      env["HUMAN_OPERATOR_EMAIL"] = operator
      stdout, stderr, status = Open3.capture3(env, "bash", "-c", audit.fetch("run"))
      refute_match AUDIT_PRIVATE, stdout + stderr, "the public log must not show members, roles or diagnostics"
      assert_empty Dir.children(env.fetch("RUNNER_TEMP")), "the private audit log must not stay on the runner"
      [status.success?, stdout + stderr]
    end
  end

  def committed_human_access_config
    File.read(File.join(ROOT, HUMAN_ACCESS_CONFIG))
  end

  def human_access_config(adopt)
    committed_human_access_config.sub(/(variable "human_owner_migration_adopt" \{.*?default\s*=\s*)(?:true|false)/m) { "#{Regexp.last_match(1)}#{adopt}" }
  end

  def owner(*members, role: "roles/owner", condition: nil)
    {"role" => role, "members" => members}.merge(condition ? {"condition" => {"title" => condition, "expression" => "true"}} : {})
  end

  # The audit is a security boundary. Ways the stage-1 exception could let a
  # standing human privilege through, or turn the check red for no reason:
  #  1. it accepts another principal, or the operator plus another principal;
  #  2. it accepts another basic role of the operator, alone or next to Owner;
  #  3. it accepts a conditional Owner, which is not the membership Terraform tracks;
  #  4. it accepts a look-alike address (suffix, prefix, wildcard, empty operator);
  #  5. it stays armed after the committed default turns false, or when the
  #     default cannot be read (file gone, block rewritten);
  #  6. it mistakes a failed gcloud call, a malformed policy or another exit
  #     status for "only the tracked Owner";
  #  7. it publishes the member, the role or the diagnostics;
  #  8. it passes without saying that the finding is still open;
  #  9. it fails on the same principal written in another letter case.
  def test_prod_human_access_audit_accepts_only_the_owner_that_stage_one_tracks
    tracked = "user:#{AUDIT_OPERATOR}"
    stage_one = human_access_config(true)
    refute_equal stage_one, human_access_config(false), "The committed migration default must be readable"

    success, output = human_access_audit([], config: stage_one)
    assert success
    assert_match(/audit clean/, output)
    refute_match STAGE_ONE_WARNING, output

    [[owner(tracked)],
     [owner("user:Operator@Reserved.Example")],
     [owner(tracked, "serviceAccount:automation@test-project.iam.gserviceaccount.com")],
     [owner(tracked), owner(tracked, role: "roles/container.viewer")]].each do |bindings|
      success, output = human_access_audit(bindings, config: stage_one)
      assert success, "Only the tracked Owner remains: #{bindings.length} binding(s)"
      assert_match STAGE_ONE_WARNING, output, "A passing run must still say that the standing Owner remains"
      refute_match(/audit clean/, output)
    end

    {
      "another user holds Owner" => [owner("user:someone@reserved.example")],
      "operator and another user hold Owner" => [owner(tracked, "user:someone@reserved.example")],
      "a group holds Owner next to the operator" => [owner(tracked, "group:ops@reserved.example")],
      "a domain holds Owner" => [owner("domain:reserved.example")],
      "everyone holds Owner" => [owner(tracked, "allUsers")],
      "operator also holds Editor" => [owner(tracked), owner(tracked, role: "roles/editor")],
      "operator holds Editor only" => [owner(tracked, role: "roles/editor")],
      "operator Owner is conditional" => [owner(tracked, condition: "temporary")],
      "operator holds Owner twice, once conditional" => [owner(tracked), owner(tracked, condition: "temporary")],
      "address with a suffix" => [owner("#{tracked}.attacker.example")],
      "address with a prefix" => [owner("user:not-#{AUDIT_OPERATOR}")],
      "principal set" => [owner("principalSet://iam.googleapis.com/locations/global/workforcePools/pool/*")],
    }.each do |name, bindings|
      success, output = human_access_audit(bindings, config: stage_one)
      refute success, name
      refute_match STAGE_ONE_WARNING, output, name
    end

    {"" => "operator unset", "*" => "wildcard operator", "user:" => "member prefix as operator", "@reserved.example" => "domain as operator"}.each do |operator, name|
      success, = human_access_audit([owner(tracked)], config: stage_one, operator: operator)
      refute success, name
    end

    rewritten = stage_one.sub('variable "human_owner_migration_adopt"', 'variable "human_owner_migration"')
    refute_equal stage_one, rewritten
    {"stage 2 default" => human_access_config(false), "config missing" => nil, "config empty" => "", "variable renamed" => rewritten,
     "default commented out" => stage_one.sub(/^(\s*)default(\s*=\s*true)/, '\1# default\2')}.each do |name, config|
      success, output = human_access_audit([owner(tracked)], config: config)
      refute success, name
      refute_match STAGE_ONE_WARNING, output, name
    end

    [[1, [owner(tracked)], nil], [3, [owner(tracked)], nil], [3, [], ""], [0, [], "{"], [0, [], "[]"], [0, [], '{"bindings": [{"role": "roles/owner"}]}']].each do |gcloud_exit, bindings, policy|
      success, output = human_access_audit(bindings, config: stage_one, gcloud_exit: gcloud_exit, policy: policy)
      refute success, "gcloud exit #{gcloud_exit}, policy #{policy.inspect}"
      refute_match STAGE_ONE_WARNING, output
    end
  end

  # Today's repository: whatever stage the committed default declares, the
  # audit must read it, so a reformatted variable block cannot change the verdict.
  def test_prod_human_access_audit_reads_the_committed_migration_stage
    default = committed_human_access_config[/variable "human_owner_migration_adopt" \{.*?default\s*=\s*(true|false)/m, 1]
    refute_nil default, "human_owner_migration_adopt needs a literal default"
    success, output = human_access_audit([owner("user:#{AUDIT_OPERATOR}")], config: committed_human_access_config)
    assert_equal default == "true", success
    assert_equal default == "true", output.match?(STAGE_ONE_WARNING)
    _, stderr, status = Open3.capture3("python3", File.join(ROOT, "scripts/check-human-prod-access.py"), "--self-test")
    assert status.success?, stderr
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
