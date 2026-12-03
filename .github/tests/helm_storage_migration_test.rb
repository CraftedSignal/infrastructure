# frozen_string_literal: true

require "base64"
require "minitest/autorun"

class HelmStorageMigrationTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SCRIPT_PATH = File.join(ROOT, "k8s/admin/migrate-helm-release-storage.rb")

  def setup
    assert File.exist?(SCRIPT_PATH), "expected guarded Helm storage migration at #{SCRIPT_PATH}"
    load SCRIPT_PATH unless defined?(HelmStorageMigration)
  end

  def test_secret_release_payload_becomes_configmap_data_without_server_metadata
    encoded_release = "H4sI-release-299"
    secret = helm_secret(encoded_release)
    secret["metadata"]["resourceVersion"] = "12345"
    secret["metadata"]["uid"] = "secret-uid"

    config_map = HelmStorageMigration.config_map_from(secret)

    assert_equal "v1", config_map.fetch("apiVersion")
    assert_equal "ConfigMap", config_map.fetch("kind")
    assert_equal "sh.helm.release.v1.craftedsignal.v299", config_map.dig("metadata", "name")
    assert_equal "craftedsignal", config_map.dig("metadata", "namespace")
    assert_equal secret.dig("metadata", "labels"), config_map.dig("metadata", "labels")
    assert_equal secret.dig("metadata", "annotations"), config_map.dig("metadata", "annotations")
    refute config_map.fetch("metadata").key?("resourceVersion")
    refute config_map.fetch("metadata").key?("uid")
    assert_equal encoded_release, config_map.dig("data", "release")
  end

  def test_existing_equivalent_configmap_makes_migration_idempotent
    secret = helm_secret("release-data")
    config_map = HelmStorageMigration.config_map_from(secret)

    assert HelmStorageMigration.same_release?(config_map, secret)

    config_map["data"]["release"] = "different"
    refute HelmStorageMigration.same_release?(config_map, secret)
  end

  def test_only_expected_deployed_revision_is_accepted
    secrets = [
      helm_secret("old", revision: 298, status: "superseded"),
      helm_secret("current", revision: 299, status: "deployed"),
    ]

    current = HelmStorageMigration.validate_current_revision!(secrets, 299)
    assert_equal "sh.helm.release.v1.craftedsignal.v299", current.dig("metadata", "name")

    error = assert_raises(HelmStorageMigration::MigrationError) do
      HelmStorageMigration.validate_current_revision!(secrets, 300)
    end
    assert_includes error.message, "expected deployed Helm revision 300"
  end

  private

  def helm_secret(release, revision: 299, status: "deployed")
    {
      "apiVersion" => "v1",
      "kind" => "Secret",
      "metadata" => {
        "name" => "sh.helm.release.v1.craftedsignal.v#{revision}",
        "namespace" => "craftedsignal",
        "labels" => {
          "name" => "craftedsignal",
          "owner" => "helm",
          "status" => status,
          "version" => revision.to_s,
        },
        "annotations" => {"migration-test" => "preserved"},
      },
      "data" => {"release" => Base64.strict_encode64(release)},
    }
  end
end
