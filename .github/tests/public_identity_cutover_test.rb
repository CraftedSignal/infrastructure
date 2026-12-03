# frozen_string_literal: true
require "minitest/autorun"
require "yaml"

class PublicIdentityCutoverTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  def read(path)
    File.read(File.join(ROOT, path))
  end

  def test_public_providers_and_bindings_are_default_off_and_separate
    shared = read("terraform/environments/shared/public_workload_identity.tf")
    scanner = read("tools/runtime-security/terraform/public_workload_identity.tf")
    [shared, scanner].each do |source|
      assert_includes source, 'var.public_identity_prepared ? 1 : 0'
      assert_includes source, 'disabled'
      assert_includes source, '!var.public_identity_enabled'
      assert_includes source, 'assertion.repository_visibility == \'public\''
      assert_includes source, 'assertion.repository_id == \'1477651392\''
      assert_includes source, 'assertion.repository_owner_id == \'217312886\''
      assert_includes source, 'assertion.ref == \'refs/heads/main\''
    end
    assert_includes shared, '"deploy-app.yml"'
    assert_includes shared, '"deploy-infra.yml"'
    assert_includes shared, '"deploy-threat-bot.yml"'
    assert_includes shared, '"deploy-kms-version-cleanup.yml"'
    assert_includes shared, '"cloudsql-backup-check.yml"'
    assert_includes scanner, 'runtime-security.yml@refs/heads/main'
    assert_includes shared, '/${workflow}@refs/heads/main'
  end

  def test_public_jobs_require_explicit_opt_in_and_keep_private_guard
    %w[deploy-app deploy-infra deploy-threat-bot deploy-kms-version-cleanup cloudsql-backup-check runtime-security].each do |name|
      source = read(".github/workflows/#{name}.yml")
      assert_includes source, "github.event.repository.private == true"
      assert_includes source, "github.event.repository.private == false && vars.PUBLIC_INFRA_EXECUTION_ENABLED == 'true'"
      assert_includes source, "github.repository_id == '1477651392'"
      assert_includes source, "github.repository_owner_id == '217312886'"
      assert_includes source, "github.ref == 'refs/heads/main'"
    end
  end

  def test_production_public_iam_and_perimeter_are_explicit
    backup = read("terraform/environments/prod/cloudsql_backup_check.tf")
    assert_match(/resource "google_service_account_iam_member" "cloudsql_backup_checker_public_workload_identity" \{\s+count\s+= var\.public_identity_prepared \? 1 : 0/, backup)
    assert_includes backup, '/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/cloudsql-backup-check.yml@refs/heads/main'
    security = read("terraform/modules/security/iam.tf")
    %w[app_deploy_public_workload_identity terraform_public_workload_identity threat_bot_deploy_public_workload_identity].each { |name| assert_includes security, name }
    assert_includes read("terraform/environments/shared/vpc_service_controls.tf"), 'public_identity_prepared'
  end
  def test_each_credentialed_job_has_visibility_identity_ref_and_event_gates
    names = %w[deploy-app deploy-infra deploy-threat-bot deploy-kms-version-cleanup cloudsql-backup-check runtime-security]
    names.each do |name|
      workflow = YAML.safe_load(read(".github/workflows/#{name}.yml"), aliases: true)
      workflow.fetch("jobs").each do |job_name, job|
        next unless job.fetch("permissions", {})["id-token"] == "write"
        gate = job.fetch("if")
        assert_includes gate, "(github.event.repository.private == false && vars.PUBLIC_INFRA_EXECUTION_ENABLED == 'true' && vars.PUBLIC_IDENTITY_PREPARED == 'true' && vars.PUBLIC_IDENTITY_ENABLED == 'true')", "#{name}/#{job_name}: public execution requires all three explicit cutover flags"
        ["github.event.repository.private == true", "github.event.repository.private == false && vars.PUBLIC_INFRA_EXECUTION_ENABLED == 'true'", "github.repository_id == '1477651392'", "github.repository_owner_id == '217312886'", "github.ref == 'refs/heads/main'"].each { |part| assert_includes gate, part, "#{name}/#{job_name}" }
        expected_events = case name
                          when "deploy-app" then %w[push workflow_dispatch]
                          when "deploy-threat-bot", "deploy-kms-version-cleanup" then %w[workflow_dispatch]
                          else %w[schedule workflow_dispatch]
                          end
        actual_events = gate.scan(/github\.event_name == '([^']+)'/).flatten.uniq.sort
        assert_equal expected_events.sort, actual_events, "#{name}/#{job_name}: only reviewed events may enter the credentialed job"
        steps = job.fetch("steps").select { |step| step.fetch("uses", "").start_with?("google-github-actions/auth@") }
        refute_empty steps, "#{name}/#{job_name}"
        steps.each do |step|
          provider = step.fetch("with").fetch("workload_identity_provider")
          if %w[shared_public_reauth production_public_reauth].include?(step["id"])
            assert_includes step.fetch("if"), "github.event.repository.private == false"
            refute_includes provider, "GCP_WORKLOAD_IDENTITY_PROVIDER"
          else
            assert_includes provider, "github.event.repository.private == true"
          end
          assert_includes provider, name == "runtime-security" ? "RUNTIME_SECURITY_PUBLIC_WIF_PROVIDER" : "GCP_PUBLIC_WORKLOAD_IDENTITY_PROVIDER"
          assert_includes step.fetch("with").fetch("audience"), name == "runtime-security" ? "RUNTIME_SECURITY_PUBLIC_WIF_PROVIDER" : "GCP_PUBLIC_WORKLOAD_IDENTITY_PROVIDER"
        end
      end
    end
  end

  def test_all_terraform_paths_use_persistent_consistent_default_off_cutover_inputs
    workflow = YAML.safe_load(read(".github/workflows/deploy-infra.yml"), aliases: true)
    jobs = workflow.fetch("jobs")
    %w[terraform terraform-prod drift].each do |name|
      env = jobs.fetch(name).fetch("env")
      assert_equal "${{ vars.PUBLIC_IDENTITY_PREPARED == 'true' }}", env.fetch("TF_VAR_public_identity_prepared")
    end
    %w[terraform drift].each do |name|
      env = jobs.fetch(name).fetch("env")
      assert_equal "${{ vars.PUBLIC_IDENTITY_ENABLED == 'true' }}", env.fetch("TF_VAR_public_identity_enabled")
    end
  end

end
