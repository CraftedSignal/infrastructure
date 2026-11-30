# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

class DependabotImageUpdatesTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def test_docker_updates_include_kubernetes_manifest_directories
    config = YAML.safe_load(File.read(File.join(ROOT, ".github/dependabot.yml")))
    docker = config.fetch("updates").find { |update| update.fetch("package-ecosystem") == "docker" }

    refute_nil docker
    assert_includes docker.fetch("directories"), "/k8s/base"
    assert_includes docker.fetch("directories"), "/k8s/temporal"
  end

  def test_python_updates_include_kubernetes_test_requirements
    config = YAML.safe_load(File.read(File.join(ROOT, ".github/dependabot.yml")))
    pip = config.fetch("updates").find { |update| update.fetch("package-ecosystem") == "pip" }

    refute_nil pip
    assert_equal "/k8s/tests", pip.fetch("directory")
  end

  def test_kubernetes_image_digests_have_version_tags_for_dependabot
    directories = %w[k8s/base k8s/temporal]
    references = directories.flat_map do |directory|
      paths = Dir.glob(File.join(ROOT, directory, "**/*.{yaml,yml}"))
      paths.flat_map do |path|
        YAML.load_stream(File.read(path)).flat_map { |document| image_references(document) }
      end
    end

    pinned_references = references.select { |reference| reference.include?("@sha256:") }
    refute_empty pinned_references
    pinned_references.each do |reference|
      assert_match(%r{(?:^|/)[^/:@]+:[^/@]+@sha256:[0-9a-f]{64}\z}, reference, reference)
    end
  end

  private

  def image_references(value)
    case value
    when Hash
      image = value["image"]
      references = if image.is_a?(String)
                     [image]
                   elsif image.is_a?(Hash) && image["repository"].is_a?(String) && image["tag"].is_a?(String)
                     ["#{image['repository']}:#{image['tag']}"]
                   else
                     []
                   end
      references + value.values.flat_map { |child| image_references(child) }
    when Array
      value.flat_map { |child| image_references(child) }
    else
      []
    end
  end
end