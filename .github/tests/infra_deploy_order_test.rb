# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "open3"
require "tempfile"

class InfraDeployOrderTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  WORKFLOW_PATH = File.join(ROOT, ".github/workflows/deploy-infra.yml")

  def setup
    @workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    @jobs = @workflow.fetch("jobs")
  end

  def test_prod_dispatch_runs_shared_prerequisites_before_prod
    shared = @jobs.fetch("terraform")
    prod = @jobs.fetch("terraform-prod")

    refute_includes shared.fetch("if", ""), "has_prod != 'true'"
    assert_includes Array(prod.fetch("needs")), "terraform"
    assert_includes prod.fetch("if"), "needs.terraform.result == 'success'"
  end

  def test_production_has_no_nominal_second_person_approval_job
    refute @jobs.key?("prod-approval")
    prod = @jobs.fetch("terraform-prod")
    assert_includes Array(prod.fetch("needs")), "terraform"
    assert_includes prod.fetch("if"), "github.ref == 'refs/heads/main'"
    assert_includes prod.fetch("if"), "needs.terraform.result == 'success'"
  end

  def test_prod_dispatch_applies_the_full_shared_plan_before_prod
    shared = @jobs.fetch("terraform")
    prod = @jobs.fetch("terraform-prod")
    plan = shared.fetch("steps").find { |step| step["name"] == "Terraform Plan" }
    apply = shared.fetch("steps").find { |step| step["name"] == "Terraform Apply" }

    assert_includes plan.fetch("run"), 'terraform plan -json -no-color -input=false -lock-timeout=5m -out="$TF_PLAN_FILE"'
    refute_match(/-target(?:=|\s)/, plan.fetch("run"))
    refute_includes plan.fetch("run"), "PROD_PREREQUISITES_ONLY"
    assert_includes apply.fetch("if"), "needs.prepare.outputs.is_apply == 'true'"
    assert_includes apply.fetch("run"), 'bash "$GITHUB_WORKSPACE/.github/scripts/apply-terraform-plan.sh" shared'
    assert_includes Array(prod.fetch("needs")), "terraform"
    assert_includes prod.fetch("if"), "needs.terraform.result == 'success'"
  end

  def test_prod_apply_does_not_mutate_waf_outside_the_approved_plan
    prod = @jobs.fetch("terraform-prod")
    runs = prod.fetch("steps").map { |step| step["run"] }.compact.join("\n")
    refute_includes runs, "reconcile-waf-duplicates.sh"
    refute_match(/gcloud\s+compute\s+security-policies\s+rules\s+delete/, runs)
  end

  def test_dispatch_revision_is_bound_before_credentials_and_manual_dispatch_still_works
    inputs = (@workflow["on"] || @workflow[true]).fetch("workflow_dispatch").fetch("inputs")
    refute_nil inputs['expected_revision'], 'Dispatch must accept the CI-validated revision'
    assert_equal 'string', inputs.fetch('expected_revision').fetch('type')
    assert_equal false, inputs.fetch('expected_revision').fetch('required')
    steps = @jobs.fetch('prepare').fetch('steps')
    revision = steps.find { |step| step['name'] == 'Set deployment matrix' }
    refute_nil revision
    assert_equal revision, steps.first
    assert_equal '${{ inputs.expected_revision }}', revision.dig('env', 'EXPECTED_REVISION')
    script = revision.fetch('run')
    commit = "a" * 40
    Tempfile.create('infra-dispatch-output') do |output|
      env = {'GITHUB_SHA' => commit, 'EVENT_NAME' => 'workflow_dispatch', 'INPUT_ENV' => 'prod',
             'INPUT_ACTION' => 'plan', 'STATE_AUDIT_PREPARED' => 'true', 'STATE_BUCKET_PERMISSION_ALERT_VERIFIED' => 'true',
             'SHARED_STATE_MIGRATED' => 'true', 'PROD_STATE_MIGRATED' => 'true', 'GITHUB_OUTPUT' => output.path}
      ['', commit].each do |expected|
        _out, _err, status = Open3.capture3(env.merge('EXPECTED_REVISION' => expected), 'bash', '-c', script)
        assert status.success?, "Expected manual or matching dispatch to pass"
      end
      ['b' * 40, 'a' * 39, 'a' * 41, 'A' * 40, 'unexpected-revision-marker', " #{commit}"].each do |expected|
        out, err, status = Open3.capture3(env.merge('EXPECTED_REVISION' => expected), 'bash', '-c', script)
        refute status.success?, "Expected invalid or mismatched revision to fail"
        refute_includes out + err, expected
      end
    end
    %w[terraform terraform-prod].each do |job|
      assert_includes Array(@jobs.fetch(job).fetch('needs')), 'prepare'
    end
  end

  def test_scanner_handoff_requires_explicit_same_revision_production_apply
    step = @jobs.fetch('prepare').fetch('steps').find { |entry| entry['name'] == 'Set deployment matrix' }
    script = step.fetch('run')
    commit = 'a' * 40
    Tempfile.create('scanner-handoff-output') do |output|
      env = {'GITHUB_SHA' => commit, 'EXPECTED_REVISION' => commit,
             'EVENT_NAME' => 'workflow_dispatch', 'INPUT_ENV' => 'prod', 'INPUT_ACTION' => 'apply',
             'INPUT_DEPLOYMENT_SCOPE' => 'scanner-iam-handoff', 'STATE_AUDIT_PREPARED' => 'true',
             'STATE_BUCKET_PERMISSION_ALERT_VERIFIED' => 'true', 'SHARED_STATE_MIGRATED' => 'true',
             'PROD_STATE_MIGRATED' => 'true', 'GITHUB_OUTPUT' => output.path}
      _out, _err, status = Open3.capture3(env, 'bash', '-c', script)
      assert status.success?, 'Explicit reviewed production handoff must be dispatchable'
      [{'EXPECTED_REVISION' => ''}, {'INPUT_ENV' => 'shared'}, {'INPUT_ACTION' => 'plan'}, {'EVENT_NAME' => 'schedule'}].each do |bad|
        _out, _err, status = Open3.capture3(env.merge(bad), 'bash', '-c', script)
        refute status.success?, 'Handoff must not silently run outside exact production apply dispatch'
      end
    end
  end

  def test_apply_inputs_do_not_allow_partial_shared_drift_exceptions
    inputs = (@workflow["on"] || @workflow[true]).fetch("workflow_dispatch").fetch("inputs")
    refute inputs.key?("allow_shared_drift")

    %w[terraform terraform-prod].each do |job_name|
      steps = @jobs.fetch(job_name).fetch("steps")
      plan = steps.find { |step| step["name"] == "Terraform Plan" }
      apply = steps.find { |step| step["name"] == "Terraform Apply" }

      assert_includes plan.fetch("run"), 'terraform plan -json -no-color -input=false -lock-timeout=5m -out="$TF_PLAN_FILE"'
      refute_match(/-target(?:=|\s)/, plan.fetch("run"))
      scope = job_name == 'terraform' ? 'shared' : 'prod'
      assert_includes apply.fetch("run"), "bash \"$GITHUB_WORKSPACE/.github/scripts/apply-terraform-plan.sh\" #{scope}"
    end
  end

  def test_shared_runs_vpcsc_method_check_before_plan
    steps = @jobs.fetch("terraform").fetch("steps")
    names = steps.map { |step| step["name"] }
    check = steps.find { |step| step["name"] == "Check VPC-SC method selectors" }

    assert_includes check.fetch("if"), "shared"
    assert_includes check.fetch("run"), "scripts/check-vpcsc-methods.sh"
    assert_operator names.index("Authenticate to Google Cloud"), :<, names.index(check["name"])
    assert_operator names.index(check["name"]), :<, names.index("Terraform Plan")
  end

  def test_shared_drift_uses_the_same_organization_audit_sink_inputs_as_plan
    shared_env = @jobs.fetch("terraform").fetch("env")
    drift_env = @jobs.fetch("drift").fetch("env")
    %w[TF_VAR_state_audit_organization_sink_verified].each do |key|
      assert_equal shared_env.fetch(key), drift_env.fetch(key), "shared drift needs the same sink inputs"
    end
    %w[private public].each do |visibility|
      steps = %w[terraform drift].map { |job| @jobs.fetch(job).fetch("steps").find { |step| step["name"] == "Configure #{visibility} confidential Terraform inputs" } }
      assert_equal steps[0].dig("env", "STATE_AUDIT_ORG_SINK_WRITER_IDENTITY"), steps[1].dig("env", "STATE_AUDIT_ORG_SINK_WRITER_IDENTITY")
    end
  end

  def test_metadata_adoption_is_enabled_only_for_shared_plan_and_drift
    flag = "TF_VAR_adopt_shared_metadata_bindings"
    assert_equal "true", @jobs.fetch("terraform").fetch("env").fetch(flag, nil)
    refute @jobs.fetch("terraform-prod").fetch("env").key?(flag)
    refute @jobs.fetch("drift").fetch("env").key?(flag)
    step = @jobs.fetch("drift").fetch("steps").find { |item| item["name"] == "Check full refreshed Terraform drift" }
    script = step.fetch("run").sub('bash "$GITHUB_WORKSPACE/.github/scripts/check-terraform-drift.sh"', 'printf "%s" "${TF_VAR_adopt_shared_metadata_bindings-unset}"')
    {"shared" => "true", "prod" => "unset"}.each do |scope, expected|
      env = {flag => nil, "TERRAFORM_SCOPE" => scope, "FEED_READER_RUNTIME_IDENTITY_READY" => "false", "STATE_BUCKET_AUDIT_PREPARED" => "true",
             "SHARED_STATE_BACKEND_MIGRATED" => "true", "STATE_BACKENDS_MIGRATED" => "true",
             "REMOVE_SHARED_STORAGE_ADMIN" => "true"}
      out, err, status = Open3.capture3(env, "bash", "-c", script)
      assert status.success?, err
      assert_equal expected, out
    end
  end

  def test_feed_reader_identity_marker_is_nonsecret_and_shared_only
    flag = "TF_VAR_feed_reader_runtime_identity_ready"
    expression = "${{ vars.FEED_READER_RUNTIME_IDENTITY_READY == 'true' }}"
    assert_equal expression, @jobs.fetch("terraform").fetch("env").fetch(flag, nil)
    refute @jobs.fetch("terraform-prod").fetch("env").key?(flag)
    refute @jobs.fetch("drift").fetch("env").key?(flag)
    step = @jobs.fetch("drift").fetch("steps").find { |item| item["name"] == "Check full refreshed Terraform drift" }
    assert_equal expression, step.fetch("env").fetch("FEED_READER_RUNTIME_IDENTITY_READY", nil)
    script = step.fetch("run").sub('bash "$GITHUB_WORKSPACE/.github/scripts/check-terraform-drift.sh"', 'printf "%s" "${TF_VAR_feed_reader_runtime_identity_ready-unset}"')
    %w[true false].product(%w[shared prod]).each do |ready, scope|
      env = {flag => nil, "TERRAFORM_SCOPE" => scope, "FEED_READER_RUNTIME_IDENTITY_READY" => ready,
             "STATE_BUCKET_AUDIT_PREPARED" => "true", "SHARED_STATE_BACKEND_MIGRATED" => "true",
             "STATE_BACKENDS_MIGRATED" => "true", "REMOVE_SHARED_STORAGE_ADMIN" => "true"}
      out, err, status = Open3.capture3(env, "bash", "-c", script)
      assert status.success?, err
      assert_equal(scope == "shared" ? ready : "unset", out)
    end
  end

  def test_each_environment_declares_its_dedicated_backend
    {"shared" => "craftedsignal-tfstate-shared-671785339580", "prod" => "craftedsignal-tfstate-prod-589210153874"}.each do |scope, bucket|
      source = File.read(File.join(ROOT, "terraform/environments/#{scope}/main.tf"))
      backend = source.match(/backend "gcs"\s*\{([^}]*)\}/m)
      refute_nil backend, "#{scope} must declare a GCS backend"
      assert_match(/bucket\s*=\s*"#{Regexp.escape(bucket)}"/, backend[1])
      assert_match(/prefix\s*=\s*"#{Regexp.escape(scope)}"/, backend[1])
    end
  end

  def test_state_migration_is_explicit_and_audit_gated
    shared = @jobs.fetch("terraform")
    prod = @jobs.fetch("terraform-prod")
    drift = @jobs.fetch("drift")
    shared_steps = shared.fetch("steps")
    prod_steps = prod.fetch("steps")
    audit = shared_steps.find { |step| step["name"] == "Require Cloud Storage data-access audit logs" }
    shared_bucket_owner = shared_steps.find { |step| step["name"] == "Verify shared state bucket project ownership" }
    org_sink_check = shared_steps.find { |step| step["name"] == "Verify independent organization state-audit sink" }
    org_sink_gate = shared_steps.find { |step| step["name"] == "Require independent organization sink before state migration" }
    prod_audit = prod_steps.find { |step| step["name"] == "Require production Cloud Storage data-access audit logs" }
    prod_bucket_owner = prod_steps.find { |step| step["name"] == "Verify production state bucket project ownership" }
    shared_init = shared_steps.find { |step| step["name"] == "Terraform Init" }
    prod_init = prod_steps.find { |step| step["name"] == "Terraform Init" }
    shared_migration = shared_steps.find { |step| step["name"] == "Verify migrated state" }

    refute_nil audit
    assert_includes audit.fetch("run"), "check-state-audit-config.py"
    refute_nil shared_bucket_owner
    assert_includes shared_bucket_owner.fetch("run"), "--raw --format=json"
    assert_includes shared_bucket_owner.fetch("run"), "check-state-bucket-project.py"
    assert_includes shared_bucket_owner.fetch("if"), "STATE_BUCKET_AUDIT_PREPARED"
    refute_nil org_sink_check
    assert_includes org_sink_check.fetch("run"), "check-state-org-sink.py"
    assert_includes org_sink_check.fetch("if"), "STATE_BUCKET_AUDIT_ORG_SINK_VERIFIED"
    refute_nil org_sink_gate
    assert_includes org_sink_gate.fetch("if"), "migrate-state"
    assert_includes org_sink_gate.fetch("run"), "STATE_BUCKET_AUDIT_ORG_SINK_VERIFIED"
    refute_nil prod_audit
    assert_includes prod_audit.fetch("run"), "check-state-audit-config.py"
    refute_nil prod_bucket_owner
    assert_includes prod_bucket_owner.fetch("run"), "--raw --format=json"
    assert_includes prod_bucket_owner.fetch("run"), "check-state-bucket-project.py"
    assert_includes prod_bucket_owner.fetch("if"), "STATE_BUCKET_AUDIT_PREPARED"
    assert_operator prod_steps.index(prod_audit), :<, prod_steps.index(prod_init)
    assert_operator prod_steps.index(prod_bucket_owner), :<, prod_steps.index(prod_init)
    assert_includes shared_init.fetch("run"), "-migrate-state -force-copy"
    assert_includes shared_init.fetch("run"), "craftedsignal-tfstate"
    assert_includes prod_init.fetch("run"), "-migrate-state -force-copy"
    assert_includes shared_migration.fetch("run"), "remove-legacy-state-iam.sh"
    assert_includes drift.fetch("if"), "vars.STATE_BUCKET_AUDIT_PREPARED == 'true'"
    assert_includes drift.fetch("if"), "vars.SHARED_STATE_BACKEND_MIGRATED == 'true'"
    assert_includes drift.fetch("if"), "vars.PROD_STATE_BACKEND_MIGRATED == 'true'"
  end
end
