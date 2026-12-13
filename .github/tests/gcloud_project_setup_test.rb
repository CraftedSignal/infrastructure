# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "shellwords"
require "tmpdir"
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

  def test_app_defaults_keep_the_production_project_without_config_set_probes
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-app.yml")), aliases: true)
    job = workflow.fetch("jobs").fetch("deploy-prod")
    steps = job.fetch("steps")
    project = "${{ secrets.GCP_PROJECT_ID_PROD }}"
    auth = steps.find { |step| step["uses"].to_s.start_with?("google-github-actions/auth@") }
    setup = steps.find { |step| step["uses"].to_s.start_with?("google-github-actions/setup-gcloud@") }

    refute setup.fetch("with", {}).key?("project_id"), "app setup must not call config set project"
    assert_equal project, auth.fetch("with").fetch("project_id")
    assert_equal true, auth.fetch("with").fetch("export_environment_variables", true)
    assert_operator steps.index(auth), :<, steps.index(setup)
    [job, *steps].each do |scope|
      value = scope.fetch("env", {})["CLOUDSDK_CORE_PROJECT"]
      assert_equal project, value if value
    end

    attestation = steps.find { |step| step["name"] == "Create Binary Authorization attestation" }
    assert_equal project, attestation.fetch("env").fetch("PROJECT_ID")
    credentials = steps.find { |step| step["uses"].to_s.start_with?("google-github-actions/get-gke-credentials@") }
    assert_equal project, credentials.fetch("with").fetch("project_id")
  end

  def test_app_attestation_passes_the_explicit_project_and_propagates_failures
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-app.yml")), aliases: true)
    step = workflow.fetch("jobs").fetch("deploy-prod").fetch("steps").find do |item|
      item["name"] == "Create Binary Authorization attestation"
    end
    Dir.mktmpdir do |dir|
      executable = File.join(dir, "gcloud")
      File.write(executable, <<~'SH')
        #!/bin/bash
        printf '%s\n' "$*" >> "$CALLS"
        case "$*" in
          'beta container binauthz attestations list '*)
            [[ "$FAIL_ATTESTATION" != list ]] || exit 23
            printf '%s' "$EXISTING_ATTESTATION" ;;
          'beta container binauthz attestations sign-and-create '*)
            [[ "$FAIL_ATTESTATION" != create ]] || exit 23 ;;
          *) exit 99 ;;
        esac
      SH
      File.chmod(0o755, executable)
      calls = File.join(dir, "calls")
      cases = [["", "", true, 2], ["existing", "", true, 1], ["", "list", false, 1], ["", "create", false, 2]]
      %w[true false].product(cases).each do |private_repo, (existing, failure, success, call_count)|
        File.write(calls, "")
        env = {
          "PATH" => "#{dir}:#{ENV.fetch('PATH')}", "CALLS" => calls,
          "PROJECT_ID" => "craftedsignal-prod", "ENVIRONMENT_NAME" => "prod",
          "GKE_REGION" => "europe-west1", "AR_DIGEST_IMAGE" => "example/image@sha256:1234",
          "REPOSITORY_PRIVATE" => private_repo, "EXISTING_ATTESTATION" => existing,
          "FAIL_ATTESTATION" => failure
        }
        output, error, status = Open3.capture3(env, "bash", "-eo", "pipefail", "-c", step.fetch("run"))
        assert_equal success, status.success?, "#{private_repo}/#{failure}: #{output}#{error}"
        arguments = File.readlines(calls).map { |call| Shellwords.split(call) }
        assert_equal call_count, arguments.length
        arguments.each do |args|
          project_flag = args.index("--project")
          refute_nil project_flag, "attestation must select its project explicitly"
          assert_equal "craftedsignal-prod", args[project_flag + 1]
        end
      end
    end
  end
end
