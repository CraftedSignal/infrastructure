# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "json"

class RepositoryWorkflowSecurityTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def workflows
    Dir[File.join(ROOT, ".github/workflows/*.yml")].to_h do |file|
      [File.basename(file), YAML.safe_load(File.read(file), aliases: true)]
    end
  end

  def events(document)
    document.fetch("on", document[true] || {}).keys
  end

  def test_workflows_declare_read_only_defaults_and_avoid_privileged_pr_events
    workflows.each do |name, document|
      assert document.key?("permissions"), "#{name}: declare a read-only default"
      assert_kind_of Hash, document.fetch("permissions")
      refute_includes document.fetch("permissions").values, "write", name
      assert_empty(events(document) & %w[pull_request_target workflow_run], name)
    end
  end

  def test_actions_are_sha_pinned_and_checkouts_do_not_persist_tokens
    documents = workflows.merge(Dir[File.join(ROOT, ".github/actions/*/action.yml")].to_h do |file|
      [file, YAML.safe_load(File.read(file), aliases: true)]
    end)
    allowed = JSON.parse(File.read(File.join(ROOT, ".github/repository-security.json"))).fetch("workflow_actions").map { |pattern| pattern.delete_suffix("@*") }
    documents.each do |name, document|
      steps = document.fetch("jobs", {}).values.flat_map { |job| job.fetch("steps", []) }
      steps += document.dig("runs", "steps") || []
      steps.each do |step|
        action = step["uses"]
        next unless action
        assert_match(%r{\A(?:\./\.github/actions/[a-z-]+|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40})\z}, action, name)
        assert_includes allowed, action.split("@").first, "#{name}: review new action access in the repository policy" unless action.start_with?("./")
        next unless action.start_with?("actions/checkout@")
        assert_equal false, step.dig("with", "persist-credentials"), "#{name}: checkout must not retain a token"
      end
    end
  end

  def test_pr_version_sync_is_read_only_for_every_actor
    document = workflows.fetch("sync-version-pins.yml")
    assert_equal({"contents" => "read"}, document.fetch("permissions"))
    job = document.fetch("jobs").fetch("sync")
    refute_includes job.to_s, "git push"
    refute_includes job.to_s, "git commit"
    drift = job.fetch("steps").find { |step| step.fetch("name") == "Fail on drift" }
    refute drift.key?("if"), "Dependabot and human PRs must both fail on drift"
  end

  def test_ai_analysis_cannot_mint_cloud_or_app_tokens_or_run_for_public_forks
    document = workflows.fetch("claude-security-review.yml")
    analysis = document.fetch("jobs").fetch("claude-security-analysis")
    assert_includes analysis.fetch("if"), "github.event.repository.private"
    assert_includes analysis.fetch("if"), "github.event.pull_request.head.repo.full_name == github.repository"
    assert_equal({"contents" => "read", "pull-requests" => "read"}, analysis.fetch("permissions"))
    action = analysis.fetch("steps").find { |step| step.fetch("uses", "").start_with?("anthropics/") }
    assert_equal "${{ github.token }}", action.dig("with", "github_token")
    publisher = document.fetch("jobs").fetch("claude-security-review")
    assert_includes publisher.fetch("if"), "github.event.pull_request.head.repo.full_name == github.repository"
    refute publisher.fetch("steps").any? { |step| step.key?("uses") }, "Privileged review publisher must not execute PR code"
  end

  def test_required_repository_check_runs_all_prs_with_no_secrets_or_oidc
    file = File.join(ROOT, ".github/workflows/repository-checks.yml")
    assert File.file?(file), "Missing required repository CI workflow"
    document = YAML.safe_load(File.read(file), aliases: true)
    triggers = document.fetch("on", document[true])
    assert triggers.key?("pull_request")
    refute triggers.fetch("pull_request", {}).to_h.key?("paths"), "Required checks must not be skipped by path filters"
    job = document.fetch("jobs").fetch("repository-checks")
    assert_equal "repository-checks", job.fetch("name")
    assert_equal({"contents" => "read"}, document.fetch("permissions"))
    refute_match(/secrets\.|id-token|download-artifact|actions\/cache/, job.to_s)
    commands = job.fetch("steps").map { |step| step.fetch("run", "") }.join("\n")
    assert_includes commands, '.github/tests/*_test.rb'
    assert_includes commands, "python3 -m unittest discover -s .github/tests -p '*_test.py'"
  end

  def test_production_mutations_share_one_non_canceling_lock
    %w[deploy-infra.yml deploy-threat-bot.yml].each do |name|
      assert_equal({"group" => "production-changes", "cancel-in-progress" => false}, workflows.fetch(name).fetch("concurrency"))
    end
    # GitHub keeps only one pending run per group: even without canceling an
    # active run, untrusted PR validation must not replace a queued deployment.
    assert_equal({
      "group" => "${{ github.event_name == 'pull_request' && format('validate-app-pr-{0}', github.event.pull_request.number) || 'production-changes' }}",
      "cancel-in-progress" => false,
    }, workflows.fetch("deploy-app.yml").fetch("concurrency"))
  end

  def test_public_deployment_jobs_are_pinned_to_the_canonical_repository_and_trusted_events
    jobs = {
      "deploy-infra.yml" => %w[prepare terraform terraform-prod drift summary],
      "deploy-app.yml" => %w[prepare mirror deploy-prod],
      "deploy-threat-bot.yml" => %w[validate-release mirror deploy],
      "deploy-kms-version-cleanup.yml" => %w[build],
      "cloudsql-backup-check.yml" => %w[check-production-backups],
      "runtime-security.yml" => %w[scan],
    }
    jobs.each do |workflow, names|
      names.each do |name|
        condition = workflows.fetch(workflow).fetch("jobs").fetch(name).fetch("if")
        ["github.event.repository.private == false", "github.repository_id == '1477651392'",
         "github.repository_owner_id == '217312886'", "github.repository == 'CraftedSignal/infrastructure'",
         "github.ref == 'refs/heads/main'", "github.event_name"].each do |guard|
          assert_includes condition, guard, "#{workflow}/#{name} must restrict #{guard}"
        end
        refute_includes condition, "github.event_name == 'pull_request'"
      end
    end
  end

  def test_kms_publication_cannot_push_or_directly_change_production
    document = workflows.fetch("deploy-kms-version-cleanup.yml")
    assert_equal %w[build], document.fetch("jobs").keys
    job = document.fetch("jobs").fetch("build")
    assert_equal "read", job.fetch("permissions").fetch("contents")
    assert_includes job.to_s, "sa-kms-publish@craftedsignal-shared.iam.gserviceaccount.com"
    refute_match(/git push|run jobs update|GCP_SERVICE_ACCOUNT_PROD/, job.to_s)
  end

  def test_all_jobs_have_bounded_ephemeral_runners
    workflows.each do |name, document|
      document.fetch("jobs").each do |id, job|
        # A runner chosen through a variable or a self-hosted label can outlive the job.
        assert_includes %w[ubuntu-latest ubuntu-24.04], job.fetch("runs-on"), "#{name}/#{id}: every job must use an ephemeral hosted runner"
        assert_operator job.fetch("timeout-minutes"), :<=, 60, "#{name}/#{id}"
      end
    end
  end
end
