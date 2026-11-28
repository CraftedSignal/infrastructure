require "minitest/autorun"
require "yaml"

class RuntimeIssueWorkflowTest < Minitest::Test
  def setup
    @workflow = YAML.safe_load(File.read(File.expand_path("../workflows/runtime-security.yml", __dir__)), aliases: true)
  end

  def test_daily_inventory_is_scheduled_and_issue_writes_are_isolated_from_cloud_auth
    assert_equal [{"cron" => "17 4 * * *"}], @workflow.fetch("on", @workflow[true]).fetch("schedule")
    scan = @workflow.fetch("jobs").fetch("scan")
    report = @workflow.fetch("jobs").fetch("report")
    assert_equal({"contents" => "read", "id-token" => "write"}, scan.fetch("permissions"))
    assert_equal({"contents" => "read", "issues" => "write"}, report.fetch("permissions"))
    assert_equal "scan", report.fetch("needs")
    assert_equal false, @workflow.fetch("concurrency").fetch("cancel-in-progress")
    refute scan.key?("concurrency"), "The complete scan/report must share one lock"
    refute_match(/google-github-actions|secrets\.|id-token|gcloud|kubectl/, report.to_s)
  end

  def test_report_job_rejects_prs_and_non_main_source_before_credential_access
    report = @workflow.fetch("jobs").fetch("report")
    condition = report.fetch("if")
    assert_includes condition, "github.event.repository.private == true && ("
    assert_includes condition, "github.repository == 'CraftedSignal/infrastructure'"
    assert_includes condition, "github.ref == 'refs/heads/main'"
    assert_includes condition, "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
    assert_includes condition, "always() && !cancelled()"
    checkout = report.fetch("steps").find { |s| s.fetch("uses", "").start_with?("actions/checkout@") }
    assert_equal '${{ github.sha }}', checkout.fetch("with").fetch("ref")
    assert_equal false, checkout.fetch("with").fetch("persist-credentials")
    restore = report.fetch("steps").find { |step| step["id"] == "reports" }
    assert_equal '${{ needs.scan.outputs.report_bundle }}', restore.fetch("env").fetch("REPORT_BUNDLE")
    assert_equal true, restore.fetch("continue-on-error")
  end

  # Cloud identity must never reach a runner that outlives the job.
  def test_every_job_runs_on_a_hosted_runner
    @workflow.fetch("jobs").each do |name, job|
      assert_equal "ubuntu-latest", job.fetch("runs-on"), name
    end
  end

  def test_report_handoff_does_not_require_paid_artifact_storage
    jobs = @workflow.fetch("jobs")
    assert_equal '${{ steps.reports.outputs.bundle }}', jobs.fetch("scan").fetch("outputs").fetch("report_bundle")
    refute jobs.fetch("report").fetch("steps").any? { |step| step.fetch("uses", "").start_with?("actions/download-artifact@") }
    archive = jobs.fetch("scan").fetch("steps").find { |step| step.fetch("uses", "").start_with?("actions/upload-artifact@") }
    assert_includes archive.fetch("if"), "vars.RUNTIME_SECURITY_ARTIFACTS_ENABLED == 'true'"
  end
end
