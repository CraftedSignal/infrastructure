# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "tmpdir"

class OrgPolicyBootstrapTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SCRIPT = File.join(ROOT, "terraform/environments/shared/bootstrap-prod-org-policy-access.sh")

  def test_bootstrap_creates_tag_scope_and_conditioned_organization_binding
    Dir.mktmpdir do |directory|
      log = File.join(directory, "gcloud.log")
      fake_gcloud = File.join(directory, "gcloud")
      File.write(fake_gcloud, <<~SH)
        #!/usr/bin/env bash
        printf '%s\n' "$*" >> "$GCLOUD_TEST_LOG"
        case "$*" in
          *"tags keys describe"*)
            [ -f "$GCLOUD_TEST_STATE/key" ] || exit 1
            printf 'tagKeys/123\n'
            ;;
          *"tags keys create"*) touch "$GCLOUD_TEST_STATE/key" ;;
          *"tags values describe"*)
            [ -f "$GCLOUD_TEST_STATE/value" ] || exit 1
            printf 'tagValues/456\n'
            ;;
          *"tags values create"*) touch "$GCLOUD_TEST_STATE/value" ;;
          *"projects describe"*) printf '589210153874\n' ;;
          *"tags bindings list"*) exit 0 ;;
        esac
      SH
      File.chmod(0o755, fake_gcloud)

      env = {
        "PATH" => "#{directory}:#{ENV.fetch("PATH")}",
        "GCLOUD_TEST_LOG" => log,
        "GCLOUD_TEST_STATE" => directory,
        "ORG_ID" => "635318466516",
        "PROD_PROJECT_ID" => "craftedsignal-prod",
      }
      _stdout, stderr, status = Open3.capture3(env, SCRIPT)

      assert status.success?, stderr
      calls = File.read(log)
      assert_includes calls, "resource-manager tags keys create org-policy-scope --parent=organizations/635318466516"
      assert_includes calls, "resource-manager tags values create prod --parent=635318466516/org-policy-scope"
      assert_includes calls, "resource-manager tags bindings create --parent=//cloudresourcemanager.googleapis.com/projects/589210153874 --tag-value=635318466516/org-policy-scope/prod"
      assert_includes calls, "organizations add-iam-policy-binding 635318466516"
      assert_includes calls, "--role=roles/orgpolicy.policyAdmin"
      assert_includes calls, "--condition=^:^"
      assert_includes calls, "resource.matchTag('635318466516/org-policy-scope', 'prod')"
      assert_includes calls, "--member=serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"
    end
  end
end
