#!/usr/bin/env ruby
# frozen_string_literal: true

require "base64"
require "json"
require "open3"
require "optparse"

module HelmStorageMigration
  class MigrationError < StandardError; end

  module_function

  def config_map_from(secret)
    metadata = secret.fetch("metadata")
    release = Base64.strict_decode64(secret.fetch("data").fetch("release"))
    config_map_metadata = {
      "name" => metadata.fetch("name"),
      "namespace" => metadata.fetch("namespace"),
      "labels" => metadata.fetch("labels"),
    }
    annotations = metadata["annotations"]
    config_map_metadata["annotations"] = annotations if annotations && !annotations.empty?

    {
      "apiVersion" => "v1",
      "kind" => "ConfigMap",
      "metadata" => config_map_metadata,
      "data" => {"release" => release},
    }
  rescue ArgumentError, KeyError => error
    raise MigrationError, "invalid Helm release Secret: #{error.message}"
  end

  def same_release?(config_map, secret)
    expected = config_map_from(secret)
    config_map.dig("data", "release") == expected.dig("data", "release") &&
      config_map.dig("metadata", "labels") == expected.dig("metadata", "labels")
  end

  def validate_current_revision!(secrets, expected_revision)
    deployed = secrets.select { |secret| secret.dig("metadata", "labels", "status") == "deployed" }
    unless deployed.length == 1
      raise MigrationError, "expected exactly one deployed Helm release Secret, found #{deployed.length}"
    end

    current = deployed.first
    actual_revision = Integer(current.dig("metadata", "labels", "version"), 10)
    return current if actual_revision == expected_revision

    raise MigrationError,
      "expected deployed Helm revision #{expected_revision}, found #{actual_revision}; inspect the release before migrating"
  rescue ArgumentError, TypeError
    raise MigrationError, "deployed Helm release Secret has no numeric version label"
  end

  class CommandRunner
    def capture_json(*command, stdin_data: nil, allow_not_found: false, env: {})
      stdout, stderr, status = Open3.capture3(env, *command, stdin_data: stdin_data)
      if allow_not_found && !status.success? && stderr.include?("(NotFound)")
        return nil
      end
      unless status.success?
        detail = stderr.strip.empty? ? stdout.strip : stderr.strip
        raise MigrationError, "#{command.join(' ')} failed: #{detail}"
      end
      JSON.parse(stdout)
    rescue JSON::ParserError => error
      raise MigrationError, "#{command.join(' ')} returned invalid JSON: #{error.message}"
    end

    def run(*command, stdin_data: nil, env: {})
      stdout, stderr, status = Open3.capture3(env, *command, stdin_data: stdin_data)
      unless status.success?
        detail = stderr.strip.empty? ? stdout.strip : stderr.strip
        raise MigrationError, "#{command.join(' ')} failed: #{detail}"
      end
      stdout
    end
  end

  class CLI
    DEFAULT_CONTEXT = "gke_craftedsignal-prod_europe-west1_craftedsignal-prod"
    DEFAULT_NAMESPACE = "craftedsignal"
    DEFAULT_RELEASE = "craftedsignal"
    DEFAULT_EXPECTED_REVISION = 299

    def initialize(runner: CommandRunner.new, output: $stdout)
      @runner = runner
      @output = output
    end

    def run(arguments)
      options = parse(arguments)
      verify_context!(options.fetch(:context))
      secrets = helm_secrets(options)
      HelmStorageMigration.validate_current_revision!(secrets, options.fetch(:expected_revision))

      secrets.sort_by { |secret| Integer(secret.dig("metadata", "labels", "version"), 10) }.each do |secret|
        migrate(secret, options)
      end

      if options.fetch(:execute)
        verify_helm_release(options)
        @output.puts "Migrated and verified #{secrets.length} Helm revisions in ConfigMap storage."
        @output.puts "Secret-backed history was retained for controlled rollback and may be removed separately after validation."
      else
        @output.puts "Validated #{secrets.length} Helm revisions; no resources changed. Re-run with --execute to migrate them."
      end
      0
    rescue MigrationError, OptionParser::ParseError => error
      warn "Migration stopped: #{error.message}"
      1
    end

    private

    def parse(arguments)
      options = {
        context: DEFAULT_CONTEXT,
        namespace: DEFAULT_NAMESPACE,
        release: DEFAULT_RELEASE,
        expected_revision: DEFAULT_EXPECTED_REVISION,
        execute: false,
      }
      parser = OptionParser.new do |opts|
        opts.banner = "Usage: #{File.basename($PROGRAM_NAME)} [options]"
        opts.on("--context NAME", "Required kubectl context (default: #{DEFAULT_CONTEXT})") { |value| options[:context] = value }
        opts.on("--namespace NAME", "Helm namespace (default: #{DEFAULT_NAMESPACE})") { |value| options[:namespace] = value }
        opts.on("--release NAME", "Helm release name (default: #{DEFAULT_RELEASE})") { |value| options[:release] = value }
        opts.on("--expected-revision N", Integer, "Expected deployed revision (default: #{DEFAULT_EXPECTED_REVISION})") do |value|
          options[:expected_revision] = value
        end
        opts.on("--execute", "Create matching Helm release ConfigMaps; never deletes Secrets") { options[:execute] = true }
        opts.on("-h", "--help", "Show this help") do
          @output.puts opts
          throw :help
        end
      end
      result = catch(:help) do
        parser.parse!(arguments)
        :parsed
      end
      exit 0 if result.nil?
      raise OptionParser::InvalidArgument, arguments.join(" ") unless arguments.empty?
      options
    end

    def verify_context!(expected_context)
      actual_context = @runner.run("kubectl", "config", "current-context").strip
      return if actual_context == expected_context

      raise MigrationError, "kubectl context is #{actual_context.inspect}, expected #{expected_context.inspect}"
    end

    def helm_secrets(options)
      response = @runner.capture_json(
        "kubectl", "--context", options.fetch(:context), "--namespace", options.fetch(:namespace),
        "get", "secrets", "--selector", "owner=helm,name=#{options.fetch(:release)}", "--output", "json",
      )
      secrets = response.fetch("items")
      raise MigrationError, "no Secret-backed Helm history found" if secrets.empty?
      secrets
    end

    def migrate(secret, options)
      config_map = HelmStorageMigration.config_map_from(secret)
      name = config_map.dig("metadata", "name")
      existing = @runner.capture_json(
        "kubectl", "--context", options.fetch(:context), "--namespace", options.fetch(:namespace),
        "get", "configmap", name, "--output", "json",
        allow_not_found: true,
      )

      if existing
        unless HelmStorageMigration.same_release?(existing, secret)
          raise MigrationError, "ConfigMap #{name} exists but does not match its Secret-backed release"
        end
        @output.puts "Already migrated: #{name}"
        return
      end

      unless options.fetch(:execute)
        @output.puts "Would create: #{name}"
        return
      end

      @runner.run(
        "kubectl", "--context", options.fetch(:context), "--namespace", options.fetch(:namespace),
        "create", "--filename", "-",
        stdin_data: JSON.generate(config_map),
      )
      @output.puts "Created: #{name}"
    end

    def verify_helm_release(options)
      helm_environment = {"HELM_DRIVER" => "configmap"}
      @runner.run(
        "helm", "--kube-context", options.fetch(:context), "--namespace", options.fetch(:namespace),
        "status", options.fetch(:release),
        env: helm_environment,
      )
      @runner.run(
        "helm", "--kube-context", options.fetch(:context), "--namespace", options.fetch(:namespace),
        "history", options.fetch(:release),
        env: helm_environment,
      )
    end
  end
end

exit HelmStorageMigration::CLI.new.run(ARGV) if $PROGRAM_NAME == __FILE__
