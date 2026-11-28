# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

# A test that no pull-request job runs goes stale without anyone noticing.
class CiRunsEveryTestSuiteTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def test_every_kubernetes_check_script_runs_in_a_public_pull_request_job
    scripts = Dir[File.join(ROOT, "k8s/tests/*.sh")].map { |path| relative(path) }.sort
    refute_empty scripts

    commands = public_pull_request_commands
    unused = scripts.reject { |script| commands.include?("bash #{script}") }

    assert_empty unused, "No pull-request job runs: #{unused.join(', ')}"
  end

  def test_every_terraform_test_directory_is_tested_by_pull_request_ci
    ci = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/ci.yml")), aliases: true)
    environments = ci.dig("jobs", "terraform", "strategy", "matrix", "environment")
    modules = ci.dig("jobs", "terraform-security-modules", "strategy", "matrix", "module")
    commands = public_pull_request_commands

    directories = Dir[File.join(ROOT, "{terraform,tools}/**/tests/*.tftest.hcl")]
                  .reject { |path| path.include?("/.terraform/") }
                  .map { |path| relative(File.dirname(File.dirname(path))) }.uniq.sort
    refute_empty directories

    untested = directories.reject do |directory|
      case directory
      when %r{\Aterraform/environments/([^/]+)\z} then environments.include?(Regexp.last_match(1))
      when %r{\Aterraform/modules/([^/]+)\z} then modules.include?(Regexp.last_match(1))
      else commands.include?(directory)
      end
    end

    assert_empty untested, "Terraform tests that no pull-request job runs: #{untested.join(', ')}"
  end

  def test_every_go_test_package_is_tested_by_pull_request_ci
    packages = Dir[File.join(ROOT, "{k8s,scripts,tools}/**/*_test.go")].map { |path| relative(File.dirname(path)) }.uniq.sort
    refute_empty packages

    tested = public_pull_request_steps
             .select { |step| step.fetch("run", "").match?(/\bgo test\b/) }
             .map { |step| step["working-directory"] }
    untested = packages - tested

    assert_empty untested, "Go tests that no pull-request job runs: #{untested.join(', ')}"
  end

  private

  def relative(path)
    path.delete_prefix("#{ROOT}/")
  end

  # Steps of jobs that still run for a pull request once the repository is public.
  def public_pull_request_steps
    Dir[File.join(ROOT, ".github/workflows/*.yml")].sort.flat_map do |path|
      document = YAML.safe_load(File.read(path), aliases: true)
      triggers = document["on"] || document[true]
      next [] unless triggers.is_a?(Hash) && triggers.key?("pull_request")

      document.fetch("jobs").values.flat_map do |job|
        next [] if job.fetch("if", "").to_s.include?("github.event.repository.private == true")

        job.fetch("steps", [])
      end
    end
  end

  def public_pull_request_commands
    public_pull_request_steps.map { |step| step.fetch("run", "") }.join("\n")
  end
end
