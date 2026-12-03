# frozen_string_literal: true
require 'minitest/autorun'
require 'yaml'

class PublicRunnerApprovalWorkflowTest < Minitest::Test
  def setup
    path = File.expand_path('../workflows/deploy-infra.yml', __dir__)
    @jobs = YAML.safe_load(File.read(path), aliases: true).fetch('jobs')
  end

  def test_wait_is_followed_by_fresh_matching_auth_before_apply
    {'terraform' => ['shared', 'GCP_SERVICE_ACCOUNT'], 'terraform-prod' => ['production', 'GCP_TERRAFORM_SERVICE_ACCOUNT_PROD']}.each do |name, (scope, account)|
      steps = @jobs.fetch(name).fetch('steps')
      wait = steps.index { |x| x['id'] == "#{scope}_public_plan_approval" }
      auth = steps.index { |x| x['id'] == "#{scope}_public_reauth" }
      apply = steps.index { |x| x['name'] == 'Terraform Apply' }
      assert_operator wait, :<, auth
      assert_operator auth, :<, apply
      assert_equal "${{ secrets.#{account} }}", steps[auth].fetch('with').fetch('service_account')
      assert_includes steps[apply].fetch('if'), "steps.#{scope}_public_reauth.outcome == 'success'"
      assert_includes steps[apply].fetch('run'), '"${GOOGLE_APPLICATION_CREDENTIALS:-}" == "$EXPECTED_PUBLIC_CREDENTIALS_FILE"'
      root = scope == 'shared' ? 'shared' : 'prod'
      assert_includes steps[apply].fetch('run'), %Q(public-runner-approval.py" verify #{root})
    end
  end

  def test_failed_or_timed_out_plans_cancel_their_pending_review
    {'shared' => 'terraform', 'prod' => 'terraform-prod'}.each do |scope, plan_job|
      job = @jobs.fetch("cancel-failed-#{scope}-review")
      assert_includes job.fetch('needs'), plan_job
      assert_includes job.fetch('if'), 'always()'
      assert_includes job.fetch('if'), "needs.#{plan_job}.result != 'success'"
      assert_equal({'actions' => 'write'}, job.fetch('permissions'))
      assert_includes job.fetch('steps').first.fetch('run'), 'actions/runs/$GITHUB_RUN_ID/cancel'
    end
  end
end
