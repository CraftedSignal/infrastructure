require 'minitest/autorun'
require 'yaml'
require 'open3'
require 'tmpdir'

class CurrentMainCrossWorkflowTest < Minitest::Test
  ROOT = File.expand_path('../..', __dir__)
  def workflow(name)
    YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/#{name}.yml")), aliases: true)
  end
  def check_step(step)
    assert_equal 'Require current main', step['name']
    assert_equal '${{ github.token }}', step.dig('env', 'GH_TOKEN')
    assert_equal 'bash "$GITHUB_WORKSPACE/.github/scripts/require-current-main.sh"', step.fetch('run')
  end
  def test_every_credentialed_job_checks_main_before_authentication
    names = %w[deploy-app deploy-infra deploy-threat-bot deploy-kms-version-cleanup cloudsql-backup-check runtime-security]
    visited = 0
    names.each do |name|
      workflow(name).fetch('jobs').each do |job_name,job|
        next unless job.fetch('permissions', {})['id-token'] == 'write'
        visited += 1
        steps = job.fetch('steps')
        checkout = steps.index { |s| s.fetch('uses','').start_with?('actions/checkout@') }
        auth = steps.index { |s| s.fetch('uses','').start_with?('google-github-actions/auth@') }
        refute_nil checkout, "#{name}/#{job_name}"
        refute_nil auth, "#{name}/#{job_name}"
        check_step(steps.fetch(checkout + 1))
        assert_operator checkout + 1, :<, auth
      end
    end
    assert_equal 10, visited
  end
  def test_unprivileged_release_preparations_check_before_work_and_upload
    {'deploy-app'=>'prepare','deploy-threat-bot'=>'validate-release'}.each do |name,job|
      steps = workflow(name).fetch('jobs').fetch(job).fetch('steps')
      checkout = steps.index { |s| s.fetch('uses','').start_with?('actions/checkout@') }
      check_step(steps.fetch(checkout + 1))
    end
  end
  def test_publication_mutations_recheck_main
    expected = {
      'deploy-app'=> {'deploy-prod'=>['Create Binary Authorization attestation','Deploy with Helm']},
      'deploy-threat-bot'=> {'validate-release'=>['Transfer immutable validated metadata'], 'mirror'=>['Scan and mirror the exact released image','Upload nonsecret pin proposal'], 'deploy'=>['Create Binary Authorization attestation','Apply committed manifests']},
      'deploy-kms-version-cleanup'=> {'build'=>['Scan and publish the immutable local image']},
      'cloudsql-backup-check'=> {'check-production-backups'=>['Check and record automated backup freshness']}
    }
    expected.each do |wf,jobs|
      jobs.each do |job,names|
        steps=workflow(wf).fetch('jobs').fetch(job).fetch('steps')
        names.each do |name|
          index=steps.index { |s| s['name']==name }
          refute_nil index
          guard=steps.fetch(index - 1)
          assert_equal 'Recheck current main before operation',guard['name']
          assert_equal '${{ github.token }}',guard.dig('env','GH_TOKEN')
          assert_includes guard.fetch('run'),'require-current-main.sh'
        end
      end
    end
  end
  def test_always_runtime_archive_and_status_cannot_bypass_recheck
    steps=workflow('runtime-security').fetch('jobs').fetch('scan').fetch('steps')
    {'Archive detailed findings privately'=>'private_archive.py','Send scanner status to monitoring'=>'gcloud logging write'}.each do |name,effect|
      step=steps.find { |s| s['name']==name }
      refute_nil step
      assert_includes step.fetch('if'),'always()'
      assert_equal '${{ github.token }}',step.dig('env','GH_TOKEN')
      run=step.fetch('run')
      assert_includes run,'set -euo pipefail'
      assert_operator run.index('require-current-main.sh'), :<, run.index(effect)
    end
  end
  def test_stale_runtime_runs_never_archive_or_write_status
    steps=workflow('runtime-security').fetch('jobs').fetch('scan').fetch('steps')
    ['Archive detailed findings privately','Send scanner status to monitoring'].each do |name|
      step=steps.find { |s| s['name']==name }
      Dir.mktmpdir do |dir|
        marker=File.join(dir,'side-effect')
        {'gh'=>"#!/bin/sh\nprintf '%s\\n' \"#{'b' * 40}\"\n", 'python3'=>"#!/bin/sh\ntouch \"$MARKER\"\n", 'gcloud'=>"#!/bin/sh\ntouch \"$MARKER\"\n"}.each do |program,body|
          path=File.join(dir,program); File.write(path,body);File.chmod(0700,path)
        end
        env={'PATH'=>"#{dir}:#{ENV.fetch('PATH')}",'GITHUB_WORKSPACE'=>ROOT,'GITHUB_REPOSITORY'=>'CraftedSignal/infrastructure','GITHUB_SHA'=>'a'*40,'GH_TOKEN'=>'fixture','RUNNER_TEMP'=>dir,'GITHUB_RUN_ID'=>'1','GITHUB_RUN_ATTEMPT'=>'1','SCAN_OUTCOME'=>'success','ARCHIVE_OUTCOME'=>'success','MARKER'=>marker}
        _out,_err,status=Open3.capture3(env,'bash','-c',step.fetch('run'))
        refute status.success?, name
        refute File.exist?(marker), name
      end
    end
  end

end
