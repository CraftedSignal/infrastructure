# frozen_string_literal: true

require "minitest/autorun"

class TerraformInputsTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  # Inputs kept on purpose although nothing reads them yet. Budgets are created
  # by hand until the provider can manage them again; the module keeps the
  # intended amounts and switches (see terraform/modules/monitoring/budget.tf).
  DORMANT = {
    "terraform/modules/monitoring" => %w[
      billing_account_id monthly_budget_amount budget_currency budget_services
      enable_gke_budget gke_budget_amount enable_cloudsql_budget cloudsql_budget_amount
    ],
  }.freeze

  # An input that nothing reads still accepts values: stale defaults and
  # injected secrets for it linger without anyone needing them.
  def test_every_declared_variable_is_read_by_its_own_configuration
    unused = terraform_directories.flat_map do |directory|
      relative = directory.delete_prefix("#{ROOT}/")
      configuration = Dir[File.join(directory, "*.tf")].sort.map { |path| File.read(path) }.join("\n")
      (declared_variables(configuration) - DORMANT.fetch(relative, []))
        .reject { |name| without_declaration(configuration, name).match?(/\bvar\.#{Regexp.escape(name)}\b/) }
        .map { |name| "#{relative}: #{name}" }
    end

    assert_empty unused, "Declared but never read:\n#{unused.join("\n")}"
  end

  # A module that no configuration sources is never planned, validated or tested.
  def test_every_local_module_is_sourced_by_a_configuration
    sourced = terraform_files.flat_map do |path|
      File.read(path).scan(/^\s*source\s*=\s*"(\.{1,2}\/[^"]+)"/).flatten
          .map { |source| File.expand_path(source, File.dirname(path)) }
    end
    modules = Dir[File.join(ROOT, "terraform/modules/*")].select { |path| File.directory?(path) }.sort
    refute_empty modules

    unsourced = (modules - sourced).map { |path| path.delete_prefix("#{ROOT}/") }

    assert_empty unsourced, "Modules that no configuration uses: #{unsourced.join(', ')}"
  end

  # An example that sets an input the configuration no longer declares sends
  # the reader to configure something that has no effect.
  def test_example_variable_files_only_set_declared_variables
    examples = Dir[File.join(ROOT, "terraform/environments/*/terraform.tfvars.example")].sort
    refute_empty examples

    stale = examples.flat_map do |example|
      directory = File.dirname(example)
      declared = declared_variables(Dir[File.join(directory, "*.tf")].sort.map { |path| File.read(path) }.join("\n"))
      # Active assignments, and commented-out ones offered as optional overrides.
      File.read(example).scan(/^(?:# )?([a-z][a-z0-9_]*)\s*=/).flatten.uniq
          .reject { |name| declared.include?(name) }
          .map { |name| "#{example.delete_prefix("#{ROOT}/")}: #{name}" }
    end

    assert_empty stale, "Examples set variables that are not declared:\n#{stale.join("\n")}"
  end

  private

  def terraform_files
    Dir[File.join(ROOT, "{terraform,tools}/**/*.tf")].reject { |path| path.include?("/.terraform/") }
  end

  def terraform_directories
    terraform_files.map { |path| File.dirname(path) }.uniq.sort
  end

  def declared_variables(configuration)
    configuration.scan(/^variable\s+"([^"]+)"\s*\{/).flatten
  end

  # A variable validating itself is not a consumer.
  def without_declaration(configuration, name)
    start = configuration =~ /^variable\s+"#{Regexp.escape(name)}"\s*\{/
    depth = 0
    finish = (configuration.index("{", start)...configuration.length).find do |position|
      depth += 1 if configuration[position] == "{"
      depth -= 1 if configuration[position] == "}"
      depth.zero?
    end
    configuration[0...start] + configuration[(finish + 1)..-1]
  end
end
