# frozen_string_literal: true
require 'minitest/autorun'
require 'yaml'
require 'tmpdir'
require 'open3'
require 'fileutils'
require 'json'
require 'digest'

class MirrorImageTest < Minitest::Test
  ROOT = File.expand_path('../..', __dir__)
  MANIFEST = '{"schemaVersion":2,"manifests":[]}'
  DIGEST = "sha256:#{Digest::SHA256.hexdigest(MANIFEST)}"
  SOURCE = "ghcr.io/craftedsignal/threat-bot@#{DIGEST}"
  TARGET = 'europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot:v0.1.0'

  def action
    YAML.safe_load(File.read(File.join(ROOT, '.github/actions/mirror-image/action.yml')), aliases: true)
  end

  def test_copy_preserves_the_manifest_and_only_emits_a_verified_identical_digest
    with_registry do |directory, environment|
      result = run_step('mirror', environment)
      assert result.last.success?, result[1]
      calls = File.readlines(File.join(directory, 'calls')).map { |line| JSON.parse(line) }
      assert_equal ['buildx', 'imagetools', 'create', '--prefer-index=false', '--tag', TARGET,
                    '--metadata-file', File.join(directory, 'registry-copy.json'), SOURCE], calls[0]
      assert_equal 1, calls.length
      assert_equal "image-digest=#{DIGEST}\ndigest-image=#{TARGET.split(':').first}@#{DIGEST}\n", File.read(environment.fetch('GITHUB_OUTPUT'))
    end
  end

  def test_failed_copy_or_changed_digest_never_authorizes_a_proposal
    with_registry do |_directory, environment|
      [{'COPY_EXIT' => '1'}, {'RETURN_DIGEST' => "sha256:#{'c' * 64}"}].each do |changes|
        result = run_step('mirror', environment.merge(changes))
        refute result.last.success?
        refute File.exist?(environment.fetch('GITHUB_OUTPUT'))
      end
    end
  end

  def test_mutable_or_foreign_references_are_rejected_before_registry_access
    with_registry do |directory, environment|
      [[SOURCE.sub('@' + DIGEST, ':latest'), TARGET], [SOURCE, 'attacker.example/bot:v0.1.0'],
       [SOURCE, TARGET.sub('v0.1.0', "v0.1.0\nimage=evil")]].each do |source, target|
        result = run_step('source', environment.merge('SOURCE_IMAGE' => source, 'TARGET_IMAGE' => target))
        refute result.last.success?
        refute File.exist?(File.join(directory, 'calls'))
        refute File.exist?(environment.fetch('GITHUB_OUTPUT'))
      end
    end
  end

  def test_scan_is_mandatory_and_precedes_the_only_registry_writer
    steps = action.fetch('runs').fetch('steps')
    scan = steps.find { |step| step['uses'] == './.github/actions/scan-image' }
    assert_equal '${{ inputs.source-image }}', scan.dig('with', 'image-ref')
    refute scan.key?('if')
    refute scan.key?('continue-on-error')
    assert_operator steps.index(scan), :<, steps.index(steps.find { |step| step['id'] == 'mirror' })
    assert_equal 1, steps.count { |step| step.fetch('run', '').include?('docker buildx imagetools create') }
    refute steps.any? { |step| step.fetch('run', '').match?(/\bskopeo\b/) }
  end

  private

  def run_step(id, environment)
    script = action.fetch('runs').fetch('steps').find { |step| step['id'] == id }.fetch('run')
    Open3.capture3(environment, 'bash', '-c', script)
  end

  def with_registry
    Dir.mktmpdir do |directory|
      docker = File.join(directory, 'docker')
      File.write(docker, <<~PYTHON)
        #!/usr/bin/env python3
        import json, os, sys
        with open(os.environ['CALLS'], 'a') as stream:
            stream.write(json.dumps(sys.argv[1:]) + '\\n')
        if sys.argv[1:4] == ['buildx', 'imagetools', 'create']:
            metadata = sys.argv[sys.argv.index('--metadata-file') + 1]
            with open(metadata, 'w') as stream:
                json.dump({'containerimage.descriptor': {'digest': os.environ.get('RETURN_DIGEST', '#{DIGEST}')}}, stream)
            sys.exit(int(os.environ.get('COPY_EXIT', '0')))
      PYTHON
      FileUtils.chmod(0o755, docker)
      environment = {'PATH' => "#{directory}:#{ENV.fetch('PATH')}", 'SOURCE_IMAGE' => SOURCE,
                     'TARGET_IMAGE' => TARGET, 'GITHUB_OUTPUT' => File.join(directory, 'output'),
                     'REGISTRY_COPY_METADATA' => File.join(directory, 'registry-copy.json'),
                     'CALLS' => File.join(directory, 'calls')}
      yield directory, environment
    end
  end
end
