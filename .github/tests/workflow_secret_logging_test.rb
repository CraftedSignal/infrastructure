# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

class WorkflowSecretLoggingTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  WORKFLOWS = Dir.glob(File.join(ROOT, ".github/workflows/*.yml")).sort.freeze
  SECRET_EXPRESSION = /\$\{\{\s*secrets\./
  SENSITIVE_ENV_NAME = /(SECRET|TOKEN|PASSWORD|PRIVATE|CREDENTIAL|API_KEY|LICENSE_KEY|WEBHOOK)/i
  SHELL_TRACE_PATTERNS = [
    /^\s*set\s+-(?=[a-z]*x)[a-z]+(?:\s|$)/i,
    /^\s*set\s+-[a-z]+\s+-[a-z]*x[a-z]*(?:\s|$)/i,
    /^\s*set\s+-o\s+xtrace(?:\s|$)/i,
    /^\s*(?:bash|sh)\s+-[a-z]*x[a-z]*(?:\s|$)/i,
  ].freeze
  ENVIRONMENT_DUMP_PATTERNS = [
    /(?:\A\s*|[;&|]\s*)(?:command\s+)?printenv(?:\s+(?:--null|-0))?\s*(?:\z|[|;&])/,
    /(?:\A\s*|[;&|]\s*)(?:command\s+)?env(?:\s+(?:--null|-0))?\s*(?:\z|[|;&])/,
    /(?:\A\s*|[;&|]\s*)set\s*(?:\z|[|;&])/,
    /(?:\A\s*|[;&|]\s*)(?:export|declare)\s+-p\b/,
  ].freeze

  def test_repository_workflows_do_not_use_known_secret_logging_patterns
    findings = WORKFLOWS.flat_map do |path|
      workflow = YAML.safe_load(File.read(path), aliases: true)
      policy_findings(workflow, File.basename(path))
    end

    assert_empty findings, findings.join("\n")
  end

  def test_workflows_do_not_install_or_invoke_skopeo
    workflows = WORKFLOWS.select { |path| File.read(path).match?(/\bskopeo\b/i) }

    assert_empty workflows, "Skopeo is not required by the GitHub Actions workflows: #{workflows.join(', ')}"
  end

  def test_policy_detects_shell_trace_and_printing_secret_backed_environment
    workflow = {
      "jobs" => {
        "deploy" => {
          "env" => {"API_TOKEN" => "${{ secrets.API_TOKEN }}"},
          "steps" => [
            {"run" => "set -euxo pipefail\nprintf '%s' \"$API_TOKEN\""},
            {"run" => "base64 \"$API_TOKEN\""},
          ],
        },
      },
    }

    findings = policy_findings(workflow, "fixture.yml")

    assert findings.any? { |finding| finding.include?("shell tracing") }
    assert findings.any? { |finding| finding.include?("prints a secret-backed environment variable") }
  end

  def test_policy_detects_direct_secret_interpolation_and_environment_dumps
    workflow = {
      "jobs" => {
        "unsafe" => {
          "steps" => [
            {"run" => "echo '${{ secrets.API_TOKEN }}'"},
            {"env" => {"DEPLOY_TOKEN" => "${{ secrets.DEPLOY_TOKEN }}"}, "run" => "printenv"},
            {"env" => {"DEPLOY_TOKEN" => "${{ secrets.DEPLOY_TOKEN }}"}, "run" => "printenv DEPLOY_TOKEN"},
          ],
        },
      },
    }

    findings = policy_findings(workflow, "fixture.yml")

    assert findings.any? { |finding| finding.include?("interpolates secrets directly into a shell script") }
    assert findings.any? { |finding| finding.include?("dumps the environment") }
    assert findings.any? { |finding| finding.include?("prints a secret-backed environment variable") }
  end

  def test_policy_rejects_enabling_actions_debug_logging
    workflow = {"env" => {"ACTIONS_STEP_DEBUG" => true}, "jobs" => {}}

    findings = policy_findings(workflow, "fixture.yml")

    assert findings.any? { |finding| finding.include?("enables Actions debug logging") }
  end

  private

  def policy_findings(workflow, workflow_name)
    findings = []
    check_debug_environment(workflow.fetch("env", {}), workflow_name, "workflow", findings)

    workflow.fetch("jobs", {}).each do |job_name, job|
      job_env = job.fetch("env", {})
      check_debug_environment(job_env, workflow_name, "job #{job_name}", findings)

      job.fetch("steps", []).each_with_index do |step, index|
        step_name = step.fetch("name", "step #{index + 1}")
        step_env = step.fetch("env", {})
        check_debug_environment(step_env, workflow_name, "#{job_name}/#{step_name}", findings)

        script = step["run"]
        next unless script.is_a?(String)

        script = script.lines.reject { |line| line.lstrip.start_with?("#") }.join
        location = "#{workflow_name}: #{job_name}/#{step_name}"
        if SECRET_EXPRESSION.match?(script)
          findings << "#{location} interpolates secrets directly into a shell script"
        end
        if SHELL_TRACE_PATTERNS.any? { |pattern| script.lines.any? { |line| pattern.match?(line) } }
          findings << "#{location} enables shell tracing"
        end

        secret_env_names = [workflow.fetch("env", {}), job_env, step_env].each_with_object([]) do |scope, names|
          scope.each do |name, value|
            names << name.to_s if SECRET_EXPRESSION.match?(value.to_s) || SENSITIVE_ENV_NAME.match?(name.to_s)
          end
        end.uniq

        if secret_env_names.any? && ENVIRONMENT_DUMP_PATTERNS.any? { |pattern| pattern.match?(script) }
          findings << "#{location} dumps the environment while secret-backed values are in scope"
        end
        secret_env_names.each do |name|
          variable = /\$(?:\{#{Regexp.escape(name)}[^}]*\}|#{Regexp.escape(name)}(?![A-Za-z0-9_]))/
          script.each_line do |line|
            writes_variable = line.match?(/(?:\A\s*|[;&|]\s*)(?:command\s+)?(?:echo|printf|print|logger|cat|head|tail|base64|od)\b/i) &&
              variable.match?(line)
            prints_named_variable = line.match?(/(?:\A\s*|[;&|]\s*)(?:command\s+)?printenv\b[^\n]*\b#{Regexp.escape(name)}\b/)
            if writes_variable || prints_named_variable
              findings << "#{location} prints a secret-backed environment variable"
              break
            end
          end
        end
      end
    end
    findings
  end

  def check_debug_environment(environment, workflow_name, location, findings)
    environment.each do |name, value|
      next unless %w[ACTIONS_STEP_DEBUG ACTIONS_RUNNER_DEBUG].include?(name.to_s)
      next if value == false || value.to_s.casecmp("false").zero?

      findings << "#{workflow_name}: #{location} enables Actions debug logging"
    end
  end
end