# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "yaml"

class ErrorReportingIngestOnlyTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def read(path)
    File.read(File.join(ROOT, path))
  end

  def test_no_environment_can_deploy_or_route_incidents_to_a_resolver
    paths = Dir[File.join(ROOT, "terraform/{modules/error_reporting,environments/prod,environments/demo}/*.tf")]
    configuration = paths.map { |path| File.read(path) }.join("\n")
    refute configuration.match?(/resource\s+"[^"]+"\s+"[^"]*resolver[^"]*"/), "resolver resources must remain retired"
    refute configuration.match?(/variable\s+"(?:error_)?resolver_/), "resolver inputs must remain retired"
    refute_includes configuration, "ERROR_RESOLVER_TOPIC"
    refute_includes configuration, "error_resolver_service_repositories"

    workflow = YAML.safe_load(read(".github/workflows/deploy-infra.yml"), aliases: true)
    workflow.fetch("jobs").each_value do |job|
      refute (job["env"] || {}).keys.any? { |key| key.start_with?("TF_VAR_error_resolver_") }
    end
    refute_includes read("terraform/environments/shared/vpc_service_controls.tf"), '"error-resolver-runtime"'

    pins = JSON.parse(read("tools/runtime-security/config.json")).fetch("pins")
    refute pins.any? { |pin| pin.fetch("repository").end_with?("/resolver") }
    assert pins.any? { |pin| pin.fetch("repository").end_with?("/error-reporting/function") }
  end

  def test_removal_retains_existing_incident_bucket_instead_of_destroying_it
    migration = Dir[File.join(ROOT, "terraform/modules/error_reporting/*.tf")].map { |path| File.read(path) }.join("\n")
    assert migration.match?(/removed\s*\{\s*from\s*=\s*google_storage_bucket\.resolver_incidents\s+lifecycle\s*\{\s*destroy\s*=\s*false\s*\}\s*\}/m), "incident history must be forgotten without destruction"
  end
end
