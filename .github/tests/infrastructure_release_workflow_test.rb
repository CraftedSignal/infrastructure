# frozen_string_literal: true
require "minitest/autorun"
require "yaml"

class InfrastructureReleaseWorkflowTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def setup
    @workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/ci.yml")), aliases: true)
    @release = @workflow.fetch("jobs")["release"]
  end

  def test_publication_requires_every_source_validation_job
    refute_nil @release, "CI has no infrastructure release publisher"
    assert_equal (@workflow.fetch("jobs").keys - ["release"]).sort, @release.fetch("needs").sort
    refute_includes @release.fetch("if"), "always()", "Failed validation must skip the publisher"
  end

  def test_only_canonical_main_pushes_receive_release_permissions
    refute_nil @release, "CI has no infrastructure release publisher"
    %w[github.repository github.repository_id github.repository_owner_id github.ref github.event_name].zip(
      %w[CraftedSignal/infrastructure 1477651392 217312886 refs/heads/main push]
    ).each do |key, value|
      assert_includes @release.fetch("if"), "#{key} == '#{value}'"
    end
    assert_equal({"contents" => "write", "checks" => "read"}, @release.fetch("permissions"))
    refute_match(/secrets\.|id-token|download-artifact|actions\/cache|terraform|google-github-actions/, @release.fetch("steps").to_s)
  end

  def test_release_uses_full_history_at_the_validated_commit_without_persisting_credentials
    refute_nil @release, "CI has no infrastructure release publisher"
    checkout = @release.fetch("steps").find { |step| step.fetch("uses", "").start_with?("actions/checkout@") }
    assert_equal 0, checkout.dig("with", "fetch-depth")
    assert_equal "${{ github.sha }}", checkout.dig("with", "ref")
    assert_equal false, checkout.dig("with", "persist-credentials")
    publisher = @release.fetch("steps").find { |step| step.key?("run") }
    assert_equal "python3 .github/scripts/release-infrastructure.py", publisher.fetch("run")
    assert_equal({"GH_TOKEN" => "${{ github.token }}"}, publisher.fetch("env"))
  end

  def test_main_publication_is_serialized_and_cannot_be_cancelled_by_a_new_push
    refute_nil @release, "CI has no infrastructure release publisher"
    assert_equal "ci-${{ github.event_name }}-${{ github.ref }}", @workflow.dig("concurrency", "group"),
                 "A manual dispatch must not replace a pending main-push publisher"
    assert_equal "${{ github.event_name == 'pull_request' }}", @workflow.dig("concurrency", "cancel-in-progress")
    assert_equal({"group" => "infrastructure-release", "cancel-in-progress" => false}, @release.fetch("concurrency"))
  end
end
