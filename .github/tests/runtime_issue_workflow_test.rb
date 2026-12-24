require "minitest/autorun"
require "yaml"
require "json"
require "tmpdir"
require "open3"
require "fileutils"

class RuntimeIssueWorkflowTest < Minitest::Test
  def setup
    @workflow = YAML.safe_load(File.read(File.expand_path("../workflows/runtime-security.yml", __dir__)), aliases: true)
  end

  def test_scanner_captures_unexpected_diagnostics_on_success_and_failure
    script = @workflow.fetch("jobs").fetch("scan").fetch("steps").find { |step| step["name"] == "Inventory and scan actual runtime artifacts" }.fetch("run")
    Dir.mktmpdir do |dir|
      fake = File.join(dir, "python3")
      File.write(fake, "#!/bin/sh\nprintf 'SYNTHETIC_PRIVATE_FINDING\n'\nprintf 'SYNTHETIC_PRIVATE_ERROR\n' >&2\nexit \"$FAKE_EXIT\"\n")
      FileUtils.chmod(0o755, fake)
      ["0", "1"].each do |code|
        env = {"PATH" => "#{dir}:#{ENV.fetch('PATH')}", "RUNNER_TEMP" => dir, "GITHUB_RUN_ID" => "123", "GITHUB_RUN_ATTEMPT" => "1", "FAKE_EXIT" => code}
        stdout, stderr, status = Open3.capture3(env, "bash", "-c", script)
        assert_equal code == "0", status.success?
        refute_match(/SYNTHETIC_PRIVATE/, stdout + stderr)
      end
    end
  end

  def test_failure_and_success_status_reach_private_monitoring_without_findings
    steps = @workflow.fetch("jobs").fetch("scan").fetch("steps")
    sender = steps.find { |step| step["name"] == "Send scanner status to monitoring" }
    refute_nil sender
    assert_includes sender.fetch("if"), "always()"
    assert_includes sender.fetch("if"), "steps.auth.outcome == 'success'"
    assert_equal '${{ steps.scan.outcome }}', sender.fetch("env").fetch("SCAN_OUTCOME")
    assert_equal '${{ steps.archive.outcome }}', sender.fetch("env").fetch("ARCHIVE_OUTCOME")
    assert_operator steps.index(sender), :<, steps.index { |step| step["name"] == "Remove private scanner state after failure or cancellation" }
    Dir.mktmpdir do |dir|
      gh = File.join(dir, "gh")
      File.write(gh, "#!/bin/sh\n[ \"$*\" = 'api repos/CraftedSignal/infrastructure/git/ref/heads/main --jq .object.sha' ] || exit 99\nprintf '%s\\n' \"$GITHUB_SHA\"\n")
      FileUtils.chmod(0o755, gh)
      fake = File.join(dir, "gcloud")
      File.write(fake, "#!/bin/sh\nprintf '%s\n' \"$*\" > \"$CAPTURE\"\nprintf 'SYNTHETIC_PRIVATE_DIAGNOSTIC\n' >&2\nexit \"$FAKE_EXIT\"\n")
      FileUtils.chmod(0o755, fake)
      reports = File.join(dir, "runtime-security-123-1")
      FileUtils.mkdir_p(reports)
      File.write(File.join(reports, "summary.json"), JSON.generate("passed" => false, "high_critical" => 0, "issues" => [{"code" => "first_party_git_pin_missing", "resource" => "gke/SYNTHETIC_PRIVATE_NAMESPACE/pod", "actual" => "SYNTHETIC_PRIVATE_IMAGE"}]))
      [["success", "success", "success", ""], ["failure", "success", "failure", "first_party_git_pin_missing"], ["success", "failure", "failure", "private_archive_failed"], ["skipped", "skipped", "failure", "private_archive_failed,scan_not_run"]].each do |scan, archive, expected, reason|
        env = {"PATH" => "#{dir}:#{ENV.fetch('PATH')}", "RUNNER_TEMP" => dir, "GITHUB_RUN_ID" => "123", "GITHUB_RUN_ATTEMPT" => "1", "GITHUB_WORKSPACE" => File.expand_path("../..", __dir__), "GITHUB_REPOSITORY" => "CraftedSignal/infrastructure", "GITHUB_SHA" => "a" * 40, "GH_TOKEN" => "fixture", "SCAN_OUTCOME" => scan, "ARCHIVE_OUTCOME" => archive, "CAPTURE" => File.join(dir, "sent"), "FAKE_EXIT" => "0"}
        out, err, status = Open3.capture3(env, "bash", "-c", sender.fetch("run"))
        assert status.success?
        refute_match(/SYNTHETIC_PRIVATE/, out + err)
        sent = File.read(env.fetch("CAPTURE"))
        refute_match(/SYNTHETIC_PRIVATE/, sent)
        payload = sent[/\{.*\}/]
        assert_equal({"status" => expected, "reason" => reason, "run_id" => "123", "run_attempt" => "1"}, JSON.parse(payload))
        assert_equal "runtime-security-status #{payload} --project=craftedsignal-shared --payload-type=json", sent.sub(/\Alogging write /, "").strip
        env["FAKE_EXIT"] = "1"
        out, err, status = Open3.capture3(env, "bash", "-c", sender.fetch("run"))
        refute status.success?
        refute_match(/SYNTHETIC_PRIVATE/, out + err)
      end
    end
  end

  # The scanner reads from Git history when a pin changed and which image it
  # replaced. A single-commit checkout cannot answer, and every pin merge would
  # report drift until its rollout had finished.
  def test_scan_checkout_holds_the_history_the_rollout_grace_reads
    scanner = File.read(File.expand_path("../../tools/runtime-security/runtime_security.py", __dir__))
    history = scanner[/^PIN_HISTORY = (\d+)$/, 1].to_i
    checkout = @workflow.dig("jobs", "scan", "steps").find { |step| step["uses"].to_s.start_with?("actions/checkout@") }
    assert_operator history, :>=, 2
    assert_equal history, checkout.dig("with", "fetch-depth")
  end

  def test_scheduled_scanner_has_public_identity_guard_and_no_public_findings
    assert_equal [{"cron" => "17 4,16 * * *"}], @workflow.fetch("on", @workflow[true]).fetch("schedule")
    jobs = @workflow.fetch("jobs")
    scan = jobs.fetch("scan")
    refute jobs.key?("report")
    assert_equal({"contents" => "read", "id-token" => "write"}, scan.fetch("permissions"))
    assert_equal false, @workflow.fetch("concurrency").fetch("cancel-in-progress")
    ["github.event.repository.private == true", "github.repository_id == '1477651392'", "github.repository_owner_id == '217312886'", "github.repository == 'CraftedSignal/infrastructure'", "github.ref == 'refs/heads/main'"].each { |guard| assert_includes scan.fetch("if"), guard }
    refute scan.key?("outputs")
    refute_match(/upload-artifact|issues: write|transfer_reports.py pack/, scan.to_s)
    archive = scan.fetch("steps").find { |step| step.fetch("run", "").include?("private_archive.py") }
    assert_includes archive.fetch("if"), "always()"
    assert_operator scan.fetch("steps").index(archive), :<, scan.fetch("steps").index { |step| step["name"] == "Remove private scanner state after failure or cancellation" }
    assert @workflow.fetch("jobs").values.all? { |job| job.fetch("runs-on") == "ubuntu-latest" }
  end
end
