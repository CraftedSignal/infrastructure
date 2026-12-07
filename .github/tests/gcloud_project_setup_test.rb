# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

class GcloudProjectSetupTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def test_infrastructure_defaults_keep_the_same_project_without_config_set_probes
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    expected_projects = {
      "terraform" => "${{ secrets.GCP_PROJECT_ID }}",
      "terraform-prod" => "${{ secrets.GCP_PROJECT_ID_PROD }}",
      "drift" => "${{ matrix.environment == 'shared' && secrets.GCP_PROJECT_ID || secrets.GCP_PROJECT_ID_PROD }}"
    }
    expected_projects.each do |job_name, project|
      job = workflow.fetch("jobs").fetch(job_name)
      steps = job.fetch("steps")
      auth = steps.find { |step| step["uses"].to_s.start_with?("google-github-actions/auth@") }
      setup = steps.find { |step| step["uses"].to_s.start_with?("google-github-actions/setup-gcloud@") }
      refute setup.fetch("with", {}).key?("project_id"), "#{job_name}: setup must not call config set project"
      # The pinned auth action exports this explicit project through GITHUB_ENV
      # as CLOUDSDK_CORE_PROJECT; unlike setup-gcloud it does not probe metadata.
      assert_equal project, auth.fetch("with").fetch("project_id"), job_name
      assert_equal true, auth.fetch("with").fetch("export_environment_variables", true), job_name
      assert_operator steps.index(auth), :<, steps.index(setup)
      [job, *steps].each do |scope|
        value = scope.fetch("env", {})["CLOUDSDK_CORE_PROJECT"]
        assert_equal project, value, job_name if value
      end
    end
  end
end
