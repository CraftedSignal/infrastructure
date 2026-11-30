# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "tmpdir"
require "fileutils"

class StateBackendMigrationTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SCRIPT = File.join(ROOT, ".github/scripts/remove-legacy-state-iam.sh")

  LEGACY_ADDRESSES = [
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyBucketOwner"]',
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyBucketReader"]',
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyObjectOwner"]',
    'google_storage_bucket_iam_binding.state_legacy_access["roles/storage.legacyObjectReader"]'
  ].freeze

  def run_cleanup(state_addresses, fail_list: false)
    Dir.mktmpdir do |directory|
      bin = File.join(directory, "bin")
      FileUtils.mkdir_p(bin)
      fake_terraform = File.join(bin, "terraform")
      File.write(fake_terraform, <<~BASH)
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "$1" = "state" ] && [ "$2" = "list" ]; then
          [ "${MOCK_FAIL_LIST:-false}" != "true" ] || exit 9
          printf '%s\\n' "$MOCK_STATE_ADDRESSES"
        elif [ "$1" = "state" ] && [ "$2" = "rm" ]; then
          printf '%s\\n' "$*" >> "$MOCK_STATE_RM_LOG"
        else
          exit 2
        fi
      BASH
      File.chmod(0o755, fake_terraform)
      log = File.join(directory, "state-rm.log")
      env = {
        "PATH" => "#{bin}:#{ENV.fetch('PATH')}",
        "RUNNER_TEMP" => directory,
        "MOCK_STATE_ADDRESSES" => state_addresses.join("\n"),
        "MOCK_STATE_RM_LOG" => log,
        "MOCK_FAIL_LIST" => fail_list.to_s
      }
      stdout, stderr, status = Open3.capture3(env, "bash", SCRIPT)
      [stdout + stderr, status, File.exist?(log) ? File.read(log) : ""]
    end
  end

  def test_detaches_only_the_four_legacy_state_bucket_bindings
    unrelated = 'google_storage_bucket_iam_member.shared_state_bucket_admin'
    output, status, removed = run_cleanup(LEGACY_ADDRESSES + [unrelated])

    assert status.success?, output
    LEGACY_ADDRESSES.each { |address| assert_includes removed, address }
    refute_includes removed, unrelated
  end

  def test_is_idempotent_when_legacy_resources_are_already_detached
    _output, status, removed = run_cleanup(['google_project_iam_member.terraform["roles/storage.admin"]'])

    assert status.success?
    assert_empty removed
  end

  def test_fails_closed_when_state_list_cannot_be_read
    output, status, removed = run_cleanup(LEGACY_ADDRESSES, fail_list: true)

    refute status.success?
    assert_includes output, "Could not list migrated shared Terraform state addresses"
    assert_empty removed
  end
end