# frozen_string_literal: true
require 'minitest/autorun'
require 'yaml'
require 'open3'
require 'tempfile'
class NotifierWorkflowTest < Minitest::Test
  ROOT = File.expand_path('../..', __dir__)
  def setup
    @workflow = YAML.safe_load(File.read(File.join(ROOT, '.github/workflows/deploy-infra.yml')), aliases: true)
    @jobs = @workflow.fetch('jobs')
  end
  def step(job, name)
    @jobs.fetch(job).fetch('steps').find { |s| s['name'] == name }
  end
  def test_scope_is_explicit_default_full_prod_only
    inputs = (@workflow['on'] || @workflow[true]).dig('workflow_dispatch', 'inputs')
    assert_equal %w[full notifier], inputs.dig('deployment_scope', 'options')
    assert_equal 'full', inputs.dig('deployment_scope', 'default')
    matrix = step('prepare', 'Set deployment matrix')
    assert_includes matrix.fetch('run'), 'Notifier scope requires a production dispatch'
    assert_includes @jobs.dig('prepare', 'outputs', 'deployment_scope'), 'steps.set-matrix.outputs.deployment_scope'
  end
  def test_notifier_scope_cannot_review_or_apply_shared
    assert_includes @jobs.dig('review-shared', 'if'), "needs.prepare.outputs.deployment_scope != 'notifier'"
    ['Begin public shared plan review', 'Wait for public shared plan review', 'Verify privately approved shared plan', 'Refresh public shared Google Cloud credentials', 'Terraform Apply'].each do |name|
      assert_includes step('terraform', name).fetch('if'), "needs.prepare.outputs.deployment_scope != 'notifier'"
    end
    assert_includes step('prepare', 'Require apply approvals').fetch('run'), 'DEPLOYMENT_SCOPE'
    assert_includes step('terraform', 'Record read-only shared prerequisites').fetch('run'), 'not reconciled'
  end
  def test_full_refreshed_saved_prod_plan_gated_before_unchanged_review
    names = @jobs.dig('terraform-prod', 'steps').map { |s| s['name'] }
    gate = step('terraform-prod', 'Check notifier plan scope')
    assert_includes gate.fetch('run'), 'notifier-plan.py'
    assert_equal '${{ needs.prepare.outputs.deployment_scope }}', gate.dig('env', 'DEPLOYMENT_SCOPE')
    assert_operator names.index('Check notifier plan scope'), :<, names.index('Begin public production plan review')
    assert_operator names.index('Verify notifier artifact and fresh scans'), :<, names.index('Begin public production plan review')
    assert_includes step('terraform-prod', 'Terraform Apply').fetch('if'), "steps.notifier_artifact.outcome == 'success'"
    run = step('terraform-prod', 'Terraform Apply').fetch('run')
    assert_operator run.index('public-runner-approval.py" verify prod'), :<, run.index('notifier-attest.py')
    assert_operator run.index('notifier-attest.py'), :<, run.index('terraform apply -auto-approve')
    assert_includes run, '"$TF_PLAN_FILE"'
    refute_includes @jobs.dig('terraform-prod', 'permissions').to_s, 'write-all'
  end
  def test_artifact_scans_are_all_severity_unfixed_and_private
    path = File.join(ROOT, '.github/scripts/notifier-verify.sh')
    assert File.exist?(path)
    script = File.read(path)
    %w[UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --scanners=vuln,secret --config=/dev/null --ignorefile=/dev/null govulncheck syft].each { |value| assert_includes script, value }
    # Trivy and Syft both refuse /dev/null as a configuration file, so the gate
    # could never pass. Each gets an empty configuration that the gate writes
    # itself: every built-in rule stays on and no workspace file is consulted.
    assert_includes script, %q(printf '{}\n' > "$work/trivy-secret.yaml")
    assert_includes script, %q(printf '{}\n' > "$work/syft.yaml")
    assert_includes script, '--secret-config="$work/trivy-secret.yaml"'
    assert_includes script, '--config="$work/syft.yaml"'
    refute_includes script, '--secret-config=/dev/null'
    refute_match(/syft scan[^\n]*--config=\/dev\/null/, script)
    assert_includes script, '> "$work/scan.log" 2>&1'
    assert_includes script, 'notifier-artifact.py'
    refute_match(/upload-artifact|docker run|podman|cloud-build|gcloud builds/, script)
  end
  def test_shared_preflight_does_not_require_shared_approval_for_notifier
    run = step('prepare', 'Require apply approvals').fetch('run')
    valid = "#{'a'*40}:#{Time.now.to_i+1800}:#{'b'*64}"
    env = {'GITHUB_SHA'=>'a'*40, 'HAS_PROD'=>'true', 'SHARED_APPROVAL'=>'', 'PROD_APPROVAL'=>valid, 'DEPLOYMENT_SCOPE'=>'notifier'}
    _, _, result = Open3.capture3(env, 'bash', '-c', run)
    assert result.success?
    env['PROD_APPROVAL']=''
    _, _, result = Open3.capture3(env, 'bash', '-c', run)
    refute result.success?
  end
end
