# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"
require "json"

class CiBreakglassInputsTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  HELPER = File.join(ROOT, ".github/scripts/configure-breakglass-inputs.py")
  USERS = %w[breakglass.one@craftedsignal.io].freeze
  ALERT = "recovery-watch@example.net"

  def run_guard(scope = "shared", users: JSON.generate(USERS), alert: ALERT, bootstrap: nil)
    assert File.file?(HELPER), "Missing fail-safe breakglass Terraform input guard"
    Dir.mktmpdir do |directory|
      output = File.join(directory, "env")
      stdout, stderr, status = Open3.capture3({"BREAKGLASS_USER_EMAILS" => users, "BREAKGLASS_ALERT_EMAIL" => alert, "BREAKGLASS_BOOTSTRAP_EXPIRES_AT" => bootstrap, "GITHUB_ENV" => output}, "python3", HELPER, scope)
      exports = File.exist?(output) ? File.read(output) : nil
      refute_match(/breakglass\.one@|emergency-two@|recovery-watch@/, stdout + stderr)
      yield stdout + stderr, status, exports
    end
  end

  def test_explicit_inactive_configuration_is_exported
    run_guard(users: "[]", alert: nil) do |_message, status, exports|
      assert status.success?
      assert_equal "TF_VAR_breakglass_user_emails=[]\nTF_VAR_breakglass_alert_email=\nTF_VAR_breakglass_bootstrap_expires_at=\n", exports
    end
  end

  def test_active_configuration_preserves_exact_verified_input_without_logging_it
    run_guard do |_message, status, exports|
      assert status.success?
      assert_equal "TF_VAR_breakglass_user_emails=#{JSON.generate(USERS)}\nTF_VAR_breakglass_alert_email=#{ALERT}\nTF_VAR_breakglass_bootstrap_expires_at=\n", exports
    end
    run_guard(users: '["breakglass@craftedsignal.io"]') do |_message, status, exports|
      assert status.success?
      assert_includes exports, '["breakglass@craftedsignal.io"]'
    end
  end

  def test_missing_malformed_or_wrong_count_never_exports_partial_values
    invalid = [nil, "", "not-json", "null", "{}", '"[]"', "[42]", JSON.generate([USERS.first, "emergency.two@craftedsignal.io"]), JSON.generate([USERS.first, USERS.first]), JSON.generate((1..6).map { |n| "breakglass.#{n}@craftedsignal.io" })]
    invalid.each do |users|
      run_guard(users: users) do |message, status, exports|
        refute status.success?
        assert_includes message, "BREAKGLASS_USER_EMAILS"
        assert_nil exports
      end
    end
  end

  def test_only_dedicated_exact_corporate_human_principals_are_allowed
    invalid = ["operator@reserved.example", "user:#{USERS.first}", "group:emergency@craftedsignal.io", "*", "allUsers", "breakglass.one@example.net", "breakglass+one@craftedsignal.io", "Breakglass.One@craftedsignal.io", "daily-user@craftedsignal.io", "breakglass.one@project.iam.gserviceaccount.com", "breakglass.one@craftedsignal.io\nTF_VAR_other=true"]
    invalid.each do |user|
      run_guard(users: JSON.generate([user])) do |message, status, exports|
        refute status.success?
        assert_includes message, "BREAKGLASS_USER_EMAILS"
        assert_nil exports
      end
    end
  end

  def test_active_configuration_requires_a_separate_valid_alert_address
    [nil, "", "invalid", USERS.first, "#{ALERT}\nTF_VAR_other=true", "a@b", "a b@example.net", "watch+recovery@"].each do |alert|
      run_guard(alert: alert) do |message, status, exports|
        refute status.success?
        assert_includes message, "BREAKGLASS_ALERT_EMAIL"
        assert_nil exports
      end
    end
    run_guard(users: "[]", alert: "invalid") do |message, status, exports|
      refute status.success?
      assert_includes message, "BREAKGLASS_ALERT_EMAIL"
      assert_nil exports
    end
  end

  def test_production_does_not_consume_or_require_shared_breakglass_inputs
    run_guard("prod", users: nil, alert: nil, bootstrap: "invalid") do |message, status, exports|
      assert status.success?
      assert_empty message
      assert_nil exports
    end
  end

  def test_bootstrap_expiry_is_preserved_for_active_and_expired_windows
    ["2000-01-01T00:00:00Z", (Time.now.utc + 1800).strftime("%Y-%m-%dT%H:%M:%SZ")].each do |expiry|
      run_guard(users: "[]", alert: nil, bootstrap: expiry) do |_message, status, exports|
        assert status.success?
        assert_includes exports, "TF_VAR_breakglass_bootstrap_expires_at=#{expiry}\n"
      end
    end
  end

  def test_bad_bootstrap_expiry_never_exports_partial_inputs
    future = (Time.now.utc + 7200).strftime("%Y-%m-%dT%H:%M:%SZ")
    ["not-a-time", "2026-02-30T00:00:00Z", "2026-11-16T00:00:00+00:00", "2000-01-01T00:00:00Z\nTF_VAR_other=true", future].each do |expiry|
      run_guard(bootstrap: expiry) do |message, status, exports|
        refute status.success?
        assert_includes message, "BREAKGLASS_BOOTSTRAP_EXPIRES_AT"
        assert_nil exports
      end
    end
  end

  def test_deploy_and_drift_share_fail_closed_inputs_before_any_plan
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    %w[terraform drift].each do |id|
      steps = document.dig("jobs", id, "steps")
      guard = steps.find { |step| step.fetch("run", "").include?("configure-breakglass-inputs.py") }
      refute_nil guard, "#{id} must not silently omit emergency identities"
      assert_equal "shared", guard.dig("env", "TERRAFORM_SCOPE")
      assert_equal "${{ vars.BREAKGLASS_USER_EMAILS }}", guard.dig("env", "BREAKGLASS_USER_EMAILS")
      assert_equal "${{ vars.BREAKGLASS_ALERT_EMAIL }}", guard.dig("env", "BREAKGLASS_ALERT_EMAIL")
      assert_equal "${{ vars.BREAKGLASS_BOOTSTRAP_EXPIRES_AT }}", guard.dig("env", "BREAKGLASS_BOOTSTRAP_EXPIRES_AT")
      assert_equal "matrix.environment == 'shared'", guard["if"] if id == "drift"
      operation = steps.find { |step| step["id"] == "plan" || step.fetch("run", "").include?("check-terraform-drift.sh") }
      assert_operator steps.index(guard), :<, steps.index(operation)
      mutation = steps.find { |step| step["name"] == "Remove superseded WAF rules" }
      assert_operator steps.index(guard), :<, steps.index(mutation) if mutation
    end
    refute_includes document.dig("jobs", "terraform-prod").to_s, "BREAKGLASS_"
  end
end
