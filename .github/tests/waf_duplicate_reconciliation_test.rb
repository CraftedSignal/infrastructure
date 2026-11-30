# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "tmpdir"

class WafDuplicateReconciliationTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SCRIPT = File.join(ROOT, ".github/scripts/reconcile-waf-duplicates.sh")

  def with_fake_gcloud(consolidated: true, legacy_rules: true)
    Dir.mktmpdir do |directory|
      log = File.join(directory, "gcloud.log")
      fake_gcloud = File.join(directory, "gcloud")
      File.write(fake_gcloud, <<~'SH')
        #!/usr/bin/env bash
        printf '%s\n' "$*" >> "$GCLOUD_TEST_LOG"
        case "$*" in
          *"rules describe 3100"*)
            if [ "$GCLOUD_CONSOLIDATED" = "true" ]; then
              printf '%s\n' '[{"description":"Notifier OWASP public request attacks","match":{"expr":{"expression":"evaluatePreconfiguredWaf('\''sqli-v422-stable'\'') || evaluatePreconfiguredWaf('\''xss-v422-stable'\'') || evaluatePreconfiguredWaf('\''lfi-v422-stable'\'') || evaluatePreconfiguredWaf('\''rce-v422-stable'\'')"}}}]'
            else
              printf '%s\n' '[{"description":"Incomplete","match":{"expr":{"expression":"evaluatePreconfiguredWaf('\''sqli-v422-stable'\'')"}}}]'
            fi
            ;;
          *"rules describe 3110"*)
            [ "$GCLOUD_LEGACY_RULES" = "true" ] || exit 1
            printf '%s\n' '[{"description":"Notifier OWASP file inclusion and remote code execution","match":{"expr":{"expression":"evaluatePreconfiguredWaf('\''lfi-v422-stable'\'') || evaluatePreconfiguredWaf('\''rce-v422-stable'\'')"}}}]'
            ;;
          *"rules describe 3120"*)
            [ "$GCLOUD_LEGACY_RULES" = "true" ] || exit 1
            printf '%s\n' '[{"description":"Notifier OWASP local file inclusion","match":{"expr":{"expression":"evaluatePreconfiguredWaf('\''lfi-v422-stable'\'')"}}}]'
            ;;
          *"rules describe 3130"*)
            [ "$GCLOUD_LEGACY_RULES" = "true" ] || exit 1
            printf '%s\n' '[{"description":"Notifier OWASP remote code execution","match":{"expr":{"expression":"evaluatePreconfiguredWaf('\''rce-v422-stable'\'')"}}}]'
            ;;
        esac
      SH
      File.chmod(0o755, fake_gcloud)

      env = {
        "PATH" => "#{directory}:#{ENV.fetch("PATH")}",
        "GCLOUD_TEST_LOG" => log,
        "GCLOUD_CONSOLIDATED" => consolidated.to_s,
        "GCLOUD_LEGACY_RULES" => legacy_rules.to_s,
        "PROJECT_ID" => "craftedsignal-prod",
      }
      stdout, stderr, status = Open3.capture3(env, SCRIPT)
      yield File.read(log), stdout, stderr, status
    end
  end

  def test_deletes_known_duplicates_after_verifying_consolidated_coverage
    with_fake_gcloud do |calls, _stdout, stderr, status|
      assert status.success?, stderr
      assert_includes calls, "rules describe 3100"
      assert_includes calls, "rules delete 3110"
      assert_includes calls, "rules delete 3120"
      assert_includes calls, "rules delete 3130"
    end
  end

  def test_refuses_cleanup_when_consolidated_rule_lacks_coverage
    with_fake_gcloud(consolidated: false) do |calls, _stdout, _stderr, status|
      refute status.success?
      refute_includes calls, "rules delete 3120"
      refute_includes calls, "rules delete 3130"
    end
  end

  def test_succeeds_when_current_rule_is_live_and_legacy_rules_are_absent
    with_fake_gcloud(legacy_rules: false) do |calls, _stdout, stderr, status|
      assert status.success?, stderr
      assert_includes calls, "rules describe 3100"
      refute_includes calls, "rules delete 3110"
      refute_includes calls, "rules delete 3120"
      refute_includes calls, "rules delete 3130"
    end
  end
end
