# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

class CloudSqlBackupWorkflowTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  WORKFLOW_PATH = File.join(ROOT, ".github/workflows/cloudsql-backup-check.yml")
  TERRAFORM_PATH = File.join(ROOT, "terraform/environments/prod/cloudsql_backup_check.tf")
  MONITORING_PATH = File.join(ROOT, "terraform/modules/monitoring/alerts.tf")

  def test_check_runs_on_schedule_and_only_from_main
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    triggers = workflow.fetch("on", workflow[true])
    job = workflow.fetch("jobs").fetch("check-production-backups")
    run = job.fetch("steps").find { |step| step["name"] == "Check and record automated backup freshness" }

    assert_equal "17 */2 * * *", triggers.fetch("schedule").first.fetch("cron")
    assert triggers.key?("workflow_dispatch")
    assert_includes job.fetch("if"), "github.ref == 'refs/heads/main'"
    assert_includes run.fetch("run"), "--max-age-hours 36"
    assert_includes run.fetch("run"), "write_backup_status logging write cloudsql-backup-recency"
    assert_includes run.fetch("run"), "--severity=\"$severity\""
  end

  def test_workload_identity_is_limited_to_checker_workflow_and_backup_metadata
    source = File.read(TERRAFORM_PATH)
    binding = source.match(/resource "google_service_account_iam_member" "cloudsql_backup_checker_workload_identity" \{(.*?)\n\}/m)[1]
    role = source.match(/resource "google_project_iam_custom_role" "cloudsql_backup_checker" \{(.*?)\n\}/m)[1]

    assert_includes binding, "/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"
    assert_includes role, "cloudsql.backupRuns.list"
    assert_includes role, "logging.logEntries.create"
    refute_includes role, "storage.objects"
    refute_includes role, "cloudsql.instances.update"
    refute_includes role, "monitoring.alertPolicies"
  end

  def test_monitoring_alert_covers_stale_check_results
    source = File.read(MONITORING_PATH)
    alert = source.match(/resource "google_monitoring_alert_policy" "cloudsql_backup_recency" \{(.*?)\n\}/m)[1]

    assert_includes alert, "condition_matched_log"
    assert_includes alert, "notification_channels"
    assert_includes alert, "cloudsql-backup-recency"
  end

  def test_sdk_setup_avoids_optional_project_reads_and_calls_keep_explicit_projects
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    steps = workflow.fetch("jobs").fetch("check-production-backups").fetch("steps")
    setup = steps.find { |step| step["uses"].to_s.start_with?("google-github-actions/setup-gcloud@") }
    refute setup.fetch("with", {}).key?("project_id"), "setup must not probe optional project metadata"
    run = steps.find { |step| step["name"] == "Check and record automated backup freshness" }.fetch("run")
    # Keep the existing public/private diagnostic wrapper on the log-write call.
    commands = run.gsub(/\\\n/, " ").lines.grep(/\bgcloud sql backups list\b|\bwrite_backup_status logging write\b/)
    assert_equal 2, commands.length
    commands.each { |command| assert_includes command, '--project="$PROJECT_ID"' }
    source = File.read(TERRAFORM_PATH)
    permissions = source.match(/permissions = \[(.*?)\]/m)[1].scan(/"([^"]+)"/).flatten
    assert_equal %w[cloudsql.backupRuns.list cloudsql.instances.get logging.logEntries.create serviceusage.services.use], permissions.sort
  end
end
