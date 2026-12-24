# frozen_string_literal: true
require 'minitest/autorun'
require 'yaml'

class AutomaticTerraformApplyWorkflowTest < Minitest::Test
  def setup
    path = File.expand_path('../workflows/deploy-infra.yml', __dir__)
    @jobs = YAML.safe_load(File.read(path), aliases: true).fetch('jobs')
  end

  def test_each_apply_uses_the_checked_saved_plan_without_human_approval
    {'terraform' => 'shared', 'terraform-prod' => 'production'}.each do |name, scope|
      steps = @jobs.fetch(name).fetch('steps')
      auth = steps.index { |x| x['name'] == 'Authenticate to Google Cloud' }
      safety = steps.index { |x| x['id'] == "#{scope}_plan_safety" }
      apply = steps.index { |x| x['name'] == 'Terraform Apply' }
      assert_operator auth, :<, safety
      assert_operator safety, :<, apply
      assert_includes steps[apply].fetch('if'), "needs.prepare.outputs.is_apply == 'true'"
      assert_includes steps[apply].fetch('if'), "steps.#{scope}_plan_safety.outcome == 'success'"
      assert_includes steps[apply].fetch('run'), 'require-current-main.sh'
      apply_scope = name == 'terraform' ? 'shared' : 'prod'
      assert_includes steps[apply].fetch('run'), "bash \"$GITHUB_WORKSPACE/.github/scripts/apply-terraform-plan.sh\" #{apply_scope}"
      refute_match(/approval|reauth/, steps[apply].fetch('if'))
    end
  end

  def test_normal_deployment_has_no_human_review_or_review_cancellation_path
    refute @jobs.keys.any? { |name| name.match?(/review|approval/) }
    source = @jobs.to_s
    %w[public-runner-approval.py --require-approval APPROVED_SHARED_PLAN_SHA256 APPROVED_PROD_PLAN_SHA256 EXPECTED_PUBLIC_CREDENTIALS_FILE terraform-review-].each do |value|
      refute source.include?(value), "Deployment must not depend on #{value}"
    end
    refute_includes source, 'actions/runs/$GITHUB_RUN_ID/cancel'
  end
end
