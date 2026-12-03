# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

class SecretLifecycleWorkflowTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SHARED_TERRAFORM = File.join(ROOT, "terraform/environments/shared")
  PROD_MAIN_PATH = File.join(ROOT, "terraform/environments/prod/main.tf")
  WORKFLOW_PATH = File.join(ROOT, ".github/workflows/deploy-infra.yml")

  RETIRED_INPUTS = %w[
    TF_VAR_prod_gemini_api_key
    TF_VAR_prod_smtp_app_password
    TF_VAR_error_resolver_ai_api_key
    TF_VAR_error_resolver_github_token
  ].freeze

  RETIRED_RESOURCE_NAMES = %w[
    prod_gemini_api_key
    prod_smtp_app_password
  ].freeze

  def test_ephemeral_monitoring_tokens_use_immutable_secret_versions
    configuration = File.read(File.join(ROOT, "terraform/modules/ephemeral_inputs/main.tf"))
    %w[slack_webhook error_reporting_slack_webhook].each do |name|
      block = configuration.match(/ephemeral\s+"google_secret_manager_secret_version"\s+"#{name}"\s*\{([^}]*)\}/m)
      refute_nil block
      assert_match(/\bversion\s*=\s*"[1-9][0-9]*"/, block[1])
    end
  end

  def test_deployment_stops_injecting_retired_secret_inputs
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    environments = workflow.fetch("jobs").values.map { |job| job["env"] }.compact

    RETIRED_INPUTS.each do |input|
      environments.each { |environment| refute environment.key?(input), "retired workflow input remains: #{input}" }
    end
  end

  # A secret passed to a configuration that never reads it is exposure without purpose.
  def test_every_secret_backed_terraform_input_is_read_by_a_root_the_job_runs
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)

    unread = workflow.fetch("jobs").flat_map do |name, job|
      roots = terraform_roots(job)
      job.fetch("env", {}).map do |key, value|
        next unless key.start_with?("TF_VAR_") && value.to_s.include?("secrets.")

        variable = key.delete_prefix("TF_VAR_")
        "#{name}: #{key}" if roots.none? { |root| reads_variable?(root, variable) }
      end.compact
    end

    assert_empty unread, "Secrets passed to Terraform roots that never read them: #{unread.join(', ')}"
  end

  def test_retired_shared_secret_resources_are_not_managed
    configuration = Dir[File.join(SHARED_TERRAFORM, "*.tf")].sort.map { |path| File.read(path) }.join("\n")

    RETIRED_RESOURCE_NAMES.each do |name|
      refute_match(/resource\s+"google_secret_manager_secret"\s+"#{Regexp.escape(name)}"/, configuration)
      refute_match(/resource\s+"google_secret_manager_secret_version"\s+"#{Regexp.escape(name)}"/, configuration)
    end
  end

  def test_application_and_temporal_compatibility_passwords_remain_without_secret_resources
    configuration = File.read(PROD_MAIN_PATH)

    %w[app_db_password temporal_db_password].each do |name|
      refute_match(/resource\s+"google_secret_manager_secret"\s+"#{name}"/, configuration)
      refute_match(/resource\s+"google_secret_manager_secret_version"\s+"#{name}"/, configuration)
    end
    assert_match(/resource\s+"random_password"\s+"app_db"\s*\{[^}]*lifecycle\s*\{[^}]*prevent_destroy\s*=\s*true/m, configuration)
    assert_match(/resource\s+"random_password"\s+"temporal_db"/, configuration)
    refute_match(/DB_PASSWORD\s*=/, configuration)
  end

  private

  ENVIRONMENTS = File.join(ROOT, "terraform/environments")

  # Roots a job can run in: a literal directory, a literal matrix, or any root
  # when the matrix is only known at run time.
  def terraform_roots(job)
    directory = job.dig("defaults", "run", "working-directory").to_s
    return [] unless directory.start_with?("terraform/environments/")

    name = directory.delete_prefix("terraform/environments/")
    return [name] unless name.include?("matrix.environment")

    matrix = job.dig("strategy", "matrix", "environment")
    matrix.is_a?(Array) ? matrix : Dir.children(ENVIRONMENTS).select { |entry| File.directory?(File.join(ENVIRONMENTS, entry)) }
  end

  def reads_variable?(root, variable)
    configuration = Dir[File.join(ENVIRONMENTS, root, "*.tf")].sort.map { |path| File.read(path) }.join("\n")
    without_declaration(configuration, variable).match?(/\bvar\.#{Regexp.escape(variable)}\b/)
  end

  # A variable validating itself is not a consumer.
  def without_declaration(configuration, variable)
    start = configuration =~ /^variable\s+"#{Regexp.escape(variable)}"\s*\{/
    return configuration unless start

    depth = 0
    index = configuration.index("{", start)
    finish = (index...configuration.length).find do |position|
      depth += 1 if configuration[position] == "{"
      depth -= 1 if configuration[position] == "}"
      depth.zero?
    end
    configuration[0...start] + configuration[(finish + 1)..]
  end
end
