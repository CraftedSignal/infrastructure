#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

ruby - "$repo_root" <<'RUBY'
require "yaml"

root = ARGV.fetch(0)
endpoint = 'https://aiplatform.eu.rep.googleapis.com/v1/projects/${var.project_id}/locations/eu/endpoints/openapi'
model = 'google/gemini-3.1-flash-lite'

%w[prod].each do |environment|
  main = File.read(File.join(root, "terraform/environments/#{environment}/main.tf"))

  abort "#{environment}: platform AI provider must be vertexai" unless main.match?(/provider\s*=\s*"vertexai"/)
  abort "#{environment}: platform AI endpoint must use the Vertex EU multi-region" unless main.match?(/url\s*=\s*#{Regexp.escape(endpoint.inspect)}/)
  abort "#{environment}: platform AI model must use the Vertex publisher prefix" unless main.match?(/model\s*=\s*#{Regexp.escape(model.inspect)}/)
  abort "#{environment}: test-generation model must stay on EU Vertex" unless main.match?(/test_gen_model\s*=\s*#{Regexp.escape(model.inspect)}/)
  abort "#{environment}: global Gemini Developer API endpoint remains in platform config" if main.include?("generativelanguage.googleapis.com")
  abort "#{environment}: platform must not read the Gemini API key" if main.include?('data "google_secret_manager_secret_version" "gemini_api_key"')
  abort "#{environment}: platform must not inject AI_API_KEY" if main.include?("AI_API_KEY")
end

iam = File.read(File.join(root, "terraform/modules/security/iam.tf"))
%w[app worker].each do |service|
  resource = "resource \"google_project_iam_member\" \"#{service}_vertex_ai\""
  abort "#{service}: missing Vertex AI IAM binding" unless iam.include?(resource)
end

values = YAML.safe_load(File.read(File.join(root, "k8s/charts/craftedsignal/values-prod.yaml")))
env_names = Array(values["env"]).map { |entry| entry.fetch("name") }
%w[AI_MODEL AI_TEST_GEN_MODEL].each do |name|
  abort "Helm prod values must not override #{name}" if env_names.include?(name)
end
RUBY
