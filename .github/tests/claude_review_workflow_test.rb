# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "json"
require "open3"
require "tmpdir"

class ClaudeReviewWorkflowTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  WORKFLOW = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/claude-security-review.yml")), aliases: true)
  SCHEMA = {
    "properties" => {
      "scan_status" => {"enum" => %w[not_needed completed partial unavailable]},
      "findings" => {"items" => {"properties" => {
        "path" => {"enum" => ["safe.tf"]},
        "rule" => {"enum" => ["credential_exposure"]},
      }}},
    },
  }.freeze

  def test_only_analysis_invokes_claude_and_it_has_no_write_permission
    jobs = WORKFLOW.fetch("jobs")
    actions = jobs.values.flat_map { |job| job.fetch("steps") }.select { |step| step.fetch("uses", "").start_with?("anthropics/claude-code-action@") }
    assert_equal 1, actions.length
    assert_equal({"contents" => "read", "pull-requests" => "read"}, jobs.fetch("claude-security-analysis").fetch("permissions"))
    assert_equal "${{ github.token }}", actions.first.dig("with", "github_token")
    refute actions.first.dig("with", "allowed_bots")
    assert_equal "false", actions.first.dig("env", "ACTIONS_STEP_DEBUG")
    condition = jobs.fetch("claude-security-analysis").fetch("if")
    assert_includes condition, "github.actor != 'dependabot[bot]'"
    assert_includes condition, "github.event.pull_request.user.login != 'dependabot[bot]'"
    assert_includes condition, "claude-review"
  end

  def test_oauth_provider_and_explicit_read_only_github_token_do_not_require_oidc
    analysis = WORKFLOW.fetch("jobs").fetch("claude-security-analysis")
    action = analysis.fetch("steps").find { |step| step.fetch("uses", "").start_with?("anthropics/claude-code-action@") }
    assert_equal "anthropics/claude-code-action@4411a9e9b0283becf4b924f7bce360fd7756c78c", action.fetch("uses")
    assert_equal "${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}", action.dig("with", "claude_code_oauth_token")
    refute analysis.fetch("permissions").key?("id-token")
    %w[anthropic_federation_rule_id anthropic_organization_id use_vertex use_bedrock use_foundry].each do |input|
      refute action.fetch("with").key?(input)
    end
    %w[show_full_output display_report include_fix_links].each do |input|
      assert_equal "false", action.dig("with", input)
    end
  end

  def validate(result, execution_file: nil)
    step = WORKFLOW.fetch("jobs").fetch("claude-security-analysis").fetch("steps").find { |item| item["id"] == "safe-review" }
    Dir.mktmpdir do |directory|
      input = File.join(directory, "claude-execution-output.json")
      output = File.join(directory, "output")
      File.write(input, JSON.generate(result))
      env = {"RUNNER_TEMP" => directory, "EXECUTION_FILE" => execution_file || input,
             "REVIEW_SCHEMA" => JSON.generate(SCHEMA), "GITHUB_OUTPUT" => output}
      stdout, stderr, status = Open3.capture3(env, "bash", "-c", step.fetch("run"))
      yield stdout, stderr, status, File.exist?(output) ? File.read(output) : ""
    end
  end

  def successful_result(findings = [], extra = {})
    [{"type" => "result", "subtype" => "success", "is_error" => false,
      "structured_output" => {"scan_status" => "not_needed", "findings" => findings}.merge(extra)}]
  end

  def test_valid_metadata_is_the_only_output_crossing_the_job_boundary
    result = [{"type" => "assistant", "message" => "SENSITIVE_TEST_TRANSCRIPT"}] + successful_result
    validate(result) do |stdout, stderr, status, output|
      assert status.success?, stderr
      assert_equal "review={\"scan_status\":\"not_needed\",\"findings\":[]}\n", output
      refute_includes stdout + stderr + output, "SENSITIVE_TEST"
    end
  end

  def test_model_prose_unknown_paths_and_failed_results_are_rejected_privately
    candidates = [
      successful_result([], "summary" => "SENSITIVE_TEST_SUMMARY"),
      successful_result([{"path" => "SENSITIVE_TEST_PATH", "line" => 1, "rule" => "credential_exposure"}]),
      successful_result([{"path" => "safe.tf", "line" => 0, "rule" => "credential_exposure"}]),
      [{"type" => "result", "subtype" => "error_max_turns", "is_error" => true, "result" => "SENSITIVE_TEST_ERROR"}],
    ]
    candidates.each do |candidate|
      validate(candidate) do |stdout, stderr, status, output|
        refute status.success?
        assert_empty output
        refute_includes stdout + stderr, "SENSITIVE_TEST"
      end
    end
  end

  def test_unexpected_execution_path_is_rejected
    validate(successful_result, execution_file: "/tmp/untrusted-output.json") do |_stdout, _stderr, status, output|
      refute status.success?
      assert_empty output
    end
  end
end
