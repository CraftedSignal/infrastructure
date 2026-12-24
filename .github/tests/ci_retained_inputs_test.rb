# frozen_string_literal: true
require "minitest/autorun"
require "yaml"
require "open3"
require "tmpdir"
require "json"

class CiRetainedInputsTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  HELPER = File.join(ROOT, ".github/scripts/configure-retained-inputs.py")
  READERS = '["gke-node-prod@example-project.iam.gserviceaccount.com","123456789-compute@developer.gserviceaccount.com"]'

  NETWORKS = '[{"cidr":"192.0.2.42/32","name":"reviewed-test"}]'

  def run_guard(scope, readers: READERS, networks: NETWORKS)
    assert File.file?(HELPER), "Missing fail-safe retained Terraform input guard"
    Dir.mktmpdir do |directory|
      output = File.join(directory, "env")
      stdout, stderr, status = Open3.capture3({"ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS" => readers, "PROD_MASTER_AUTHORIZED_NETWORKS" => networks, "GITHUB_ENV" => output}, "python3", HELPER, scope)
      exports = File.exist?(output) ? File.read(output) : nil
      refute_match(/gke-node-prod|123456789-compute|192\.0\.2\.42|reviewed-test/, stdout + stderr)
      yield stdout + stderr, status, exports
    end
  end

  def test_shared_missing_or_invalid_readers_fail_before_exporting_any_inputs
    [nil, "", "[]", '"not-a-list"', '["not-an-account"]', '["user:operator@example.com"]', '["node@example.iam.gserviceaccount.com",7]'].each do |readers|
      run_guard("shared", readers: readers) do |message, status, exports|
        refute status.success?
        assert_includes message, "ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS"
        assert_nil exports
      end
    end
  end

  def test_validated_exports_preserve_reader_set_without_logging_values
    run_guard("shared") do |_message, status, exports|
      assert status.success?
      assert_equal "TF_VAR_artifact_registry_reader_service_accounts=#{READERS}\n", exports
    end
    run_guard("prod", readers: nil) do |_message, status, exports|
      assert status.success?, "Production must not require shared-environment inputs"
      assert exports && exports.start_with?("TF_VAR_authorized_networks="), "Production must export its canonical master networks"
      assert JSON.parse(exports.delete_prefix("TF_VAR_authorized_networks=")) == JSON.parse(NETWORKS), "Production network input must be preserved"
    end
  end

  def test_all_deployment_and_drift_paths_require_retained_inputs_before_planning
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    shared_guard_env = %w[ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS TERRAFORM_SCOPE]
    {"terraform" => "shared", "drift" => "${{ matrix.environment }}"}.each do |id, scope|
      steps = document.dig("jobs", id, "steps")
      guard = steps.find { |step| step.fetch("run", "").include?("configure-retained-inputs.py") }
      refute_nil guard, "#{id} must not silently omit retained IAM inputs"
      assert_equal scope, guard.dig("env", "TERRAFORM_SCOPE")
      assert_equal "${{ env.ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS }}", guard.dig("env", "ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS")
      assert_equal shared_guard_env, guard.fetch("env").keys.sort
      assert_equal "matrix.environment == 'shared'", guard["if"] if id == "drift"
      operation = steps.find { |step| step["id"] == "plan" || step.fetch("run", "").include?("check-terraform-drift.sh") }
      assert_operator steps.index(guard), :<, steps.index(operation)
      mutation = steps.find { |step| step["name"] == "Remove superseded WAF rules" }
      assert_operator steps.index(guard), :<, steps.index(mutation) if mutation
    end
    production = document.dig("jobs", "terraform-prod")
    prod_steps = production.fetch("steps")
    prod_guard = prod_steps.find { |step| step.fetch("run", "").include?("configure-retained-inputs.py") }
    refute_nil prod_guard, "Production must not silently fall back to empty authorized networks"
    assert_equal "prod", prod_guard.dig("env", "TERRAFORM_SCOPE")
    assert_equal "${{ env.PROD_MASTER_AUTHORIZED_NETWORKS }}", prod_guard.dig("env", "PROD_MASTER_AUTHORIZED_NETWORKS")
    prod_plan = prod_steps.find { |step| step["id"] == "plan" }
    assert_operator prod_steps.index(prod_guard), :<, prod_steps.index(prod_plan)
    drift_steps = document.dig("jobs", "drift", "steps")
    network_guard = drift_steps.find { |step| step["name"] == "Require production master authorized networks" }
    refute_nil network_guard
    assert_equal "matrix.environment == 'prod'", network_guard["if"]
    assert_equal "prod", network_guard.dig("env", "TERRAFORM_SCOPE")
    assert_equal "${{ env.PROD_MASTER_AUTHORIZED_NETWORKS }}", network_guard.dig("env", "PROD_MASTER_AUTHORIZED_NETWORKS")
    drift_plan = drift_steps.find { |step| step.fetch("run", "").include?("check-terraform-drift.sh") }
    assert_operator drift_steps.index(network_guard), :<, drift_steps.index(drift_plan)
  end

  def test_production_budget_allowlist_is_bound_for_deploy_and_drift
    jobs = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true).fetch("jobs")
    %w[terraform-prod drift].each do |job|
      inputs = jobs.fetch(job).fetch("env")
      assert_equal "${{ secrets.TF_VAR_BILLING_ACCOUNT }}", inputs["TF_VAR_billing_account_id"], "#{job} must supply the existing billing account allowlist"
      assert_equal "${{ vars.BILLING_BUDGET_ID }}", inputs["TF_VAR_billing_budget_id"], "#{job} must supply the existing budget UUID allowlist"
    end
  end

  def test_production_master_networks_require_valid_canonical_input_without_diagnostics
    invalid = [nil, "", "not-json", "null", "{}", '[{"cidr":"0.0.0.0/0","name":"broad"}]',
               '[{"cidr":"2001:db8::/64","name":"ipv6"}]', '[{"cidr":"192.0.2.42/32"}]',
               '[{"cidr":42,"name":"wrong-type"}]', '[{"cidr":"192.0.2.42/32","name":42}]']
    invalid.each do |networks|
      run_guard("prod", readers: nil, networks: networks) do |message, status, exports|
        refute status.success?
        assert_includes message, "PROD_MASTER_AUTHORIZED_NETWORKS"
        assert_nil exports, "Invalid inputs must not create partial exports"
      end
    end
    run_guard("prod", readers: nil, networks: "[]") do |_message, status, exports|
      assert status.success?, "Explicit no-public-IP input remains valid; absence does not"
      assert_equal "TF_VAR_authorized_networks=[]\n", exports
    end
    run_guard("shared", networks: nil) do |_message, status, exports|
      assert status.success?, "Shared does not require production authorized networks"
      refute_includes exports, "TF_VAR_authorized_networks"
    end
  end

  def test_quota_migration_input_matches_between_production_apply_and_drift
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    %w[terraform-prod drift].each do |job|
      assert_equal "${{ vars.WAF_ENABLE_ENDPOINT_THROTTLES || 'true' }}",
        document.dig("jobs", job, "env", "TF_VAR_waf_enable_endpoint_throttles")
    end
  end

  def test_scanner_absence_monitoring_setting_matches_shared_apply_and_drift
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    %w[terraform drift].each do |job|
      assert_equal "${{ vars.RUNTIME_SECURITY_MONITORING_ACTIVE == 'true' }}",
        document.dig("jobs", job, "env", "TF_VAR_runtime_security_monitoring_active")
    end
  end

  def test_download_gate_opt_in_and_identifiers_match_deployment_and_drift
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    %w[terraform terraform-prod drift].each do |job|
      assert_equal "${{ vars.DOWNLOADS_ENABLED == 'true' }}", document.dig("jobs", job, "env", "TF_VAR_enable_downloads")
    end
    %w[terraform terraform-prod drift].each do |job|
      steps = document.dig("jobs", job, "steps")
      private_step = steps.find { |step| step["name"] == "Configure private confidential Terraform inputs" }
      public_step = steps.find { |step| step["name"] == "Configure public confidential Terraform inputs" }
      refute_nil private_step
      refute_nil public_step
      ids = job == "terraform" ? %w[GITHUB_REPOSITORY_ID] : job == "terraform-prod" ? %w[GITHUB_APP_ID GITHUB_INSTALLATION_ID LICENSES_GITHUB_APP_ID LICENSES_GITHUB_INSTALLATION_ID] : %w[GITHUB_REPOSITORY_ID GITHUB_APP_ID GITHUB_INSTALLATION_ID LICENSES_GITHUB_APP_ID LICENSES_GITHUB_INSTALLATION_ID]
      ids.each do |id|
        assert_equal "${{ vars.DOWNLOADS_#{id} }}", private_step.dig("env", "DOWNLOADS_#{id}")
        assert_equal "${{ secrets.PUBLIC_DOWNLOADS_#{id} }}", public_step.dig("env", "DOWNLOADS_#{id}")
      end
    end
  end

  def test_download_gate_preflight_blocks_partial_deployment_without_all_ids
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    script = document.dig("jobs", "prepare", "steps").find { |step| step["id"] == "set-matrix" }.fetch("run")
    names = %w[DOWNLOADS_GITHUB_REPOSITORY_ID DOWNLOADS_GITHUB_APP_ID DOWNLOADS_GITHUB_INSTALLATION_ID DOWNLOADS_LICENSES_GITHUB_APP_ID DOWNLOADS_LICENSES_GITHUB_INSTALLATION_ID]
    Dir.mktmpdir do |directory|
      base = {"EVENT_NAME" => "schedule", "GITHUB_OUTPUT" => File.join(directory, "output"), "DOWNLOADS_ENABLED" => "true"}
      names.each { |name| base[name] = "12345" }
      _, _, ok = Open3.capture3(base, "bash", "-c", script)
      assert ok.success?, "Configured download identifiers must pass preflight"
      names.each do |missing|
        bad = base.merge(missing => "SYNTHETIC_SECRET_invalid")
        stdout, stderr, status = Open3.capture3(bad, "bash", "-c", script)
        refute status.success?, "#{missing} must be checked before any apply"
        refute_includes stdout + stderr, "SYNTHETIC_SECRET_invalid"
      end
      _, _, disabled = Open3.capture3(base.merge("DOWNLOADS_ENABLED" => "false", names.first => ""), "bash", "-c", script)
      assert disabled.success?, "Disabled downloads must not require any identifiers"
    end
  end

  def test_pull_request_ci_invokes_all_security_regression_suites_without_credentials
    document = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/ci.yml")), aliases: true)
    assert (document["on"] || document[true]).key?("pull_request")
    job = document.dig("jobs", "regression-tests")
    refute_match(/secrets\.|id-token/, job.to_s)
    commands = job.fetch("steps").map { |step| step.fetch("run", "") }.join("\n")
    assert_includes commands, '.github/tests/*_test.rb'
    assert_includes commands, "python3 -m unittest discover -s .github/tests -p '*_test.py'"
    assert_includes commands, "python3 -m unittest discover -s tools/runtime-security -p 'test_*.py'"
    assert_includes commands, "-r k8s/tests/requirements-network.txt"
    assert_includes commands, "k8s/tests/workload-network-boundaries.sh"
    security = document.dig("jobs", "terraform-security-modules")
    refute_nil security, "Root Terraform tests do not execute child module security/WAF tests"
    assert_equal %w[security shared-waf error_reporting monitoring feed-notifier feed-site feed-reader threat-feed-storage downloads kms-version-cleanup networking change-alerts],
      security.dig("strategy", "matrix", "module")
    refute_match(/secrets\.|id-token/, security.to_s)
    assert_includes Array(job.fetch("needs")), "terraform-security-modules"
    assert_includes job.fetch("if"), "always()"
    gate = job.fetch("steps").find { |step| step["name"] == "Require module security tests" }
    refute_nil gate, "Existing required CI status must fail when module tests fail"
    ["success", "failure", "cancelled", "skipped"].each do |result|
      _stdout, _stderr, status = Open3.capture3({"SECURITY_MODULE_RESULT" => result}, "bash", "-e", "-c", gate.fetch("run"))
      assert_equal result == "success", status.success?
    end
    script = security.fetch("steps").find { |step| step.fetch("run", "").include?("terraform test") }.fetch("run")
    Dir.mktmpdir do |directory|
      executable = File.join(directory, "terraform")
      File.write(executable, "#!/bin/bash\ncase \"$1\" in init) [[ \"$*\" == *'-backend=false'* ]] || exit 98 ;; validate) ;; test) exit 42 ;; *) exit 99 ;; esac\n")
      File.chmod(0o755, executable)
      _stdout, _stderr, status = Open3.capture3({"PATH" => "#{directory}:#{ENV.fetch('PATH')}", "GITHUB_WORKSPACE" => ROOT}, "bash", "-e", "-c", script, chdir: directory)
      assert_equal 42, status.exitstatus, "A failing module security test must fail CI"
    end
    requirements = File.readlines(File.join(ROOT, "k8s/tests/requirements-network.txt")).reject { |line| line.strip.empty? || line.start_with?("#") }
    assert requirements.all? { |line| line.strip.match?(/\A[A-Za-z0-9_-]+==[0-9]+\.[0-9]+\.[0-9]+\z/) }, "Network test dependencies must use exact versions"
  end
end
