# frozen_string_literal: true

require "minitest/autorun"

class GkeNodeServiceAccountExceptionTest < Minitest::Test
  HCLToken = Struct.new(:type, :value)
  MALFORMED_TERRAFORM = "malformed Terraform configuration"
  PROJECT_IAM_RESOURCE_TYPES = %w[
    google_project_iam_binding
    google_project_iam_member
    google_project_iam_policy
  ].freeze

  ROOT = File.expand_path("../..", __dir__)
  PROD_MAIN_PATH = File.join(ROOT, "terraform/environments/prod/main.tf")
  TERRAFORM_ROOT = File.join(ROOT, "terraform")

  def test_existing_autopilot_cluster_stays_on_its_immutable_node_configuration
    production = File.read(PROD_MAIN_PATH)

    assert_match(/gke_nodes_email\s*=\s*module\.security\.gke_node_service_account_email/, production)
    assert_match(/configure_node_config\s*=\s*false/, production)
  end

  def test_terraform_never_grants_the_default_compute_service_account_a_project_role
    configuration = Dir[File.join(TERRAFORM_ROOT, "**/*.tf")].sort.map { |path| File.read(path) }.join("\n")

    assert_empty default_compute_project_iam_grants(configuration)
  end

  def test_non_iam_references_to_the_default_compute_identity_are_allowed
    configuration = <<~HCL
      resource "google_access_context_manager_service_perimeter" "production" {
        ingress_policies {
          ingress_from {
            identities = ["serviceAccount:589210153874-compute@developer.gserviceaccount.com"]
          }
        }
      }

      resource "google_project_iam_member" "terraform_provisioner" {
        role   = google_project_iam_custom_role.terraform_provisioner.id
        # This dedicated provisioner is not the 589210153874-compute@developer.gserviceaccount.com identity.
        member = "serviceAccount:${google_service_account.terraform.email}"
      }
    HCL

    assert_empty default_compute_project_iam_grants(configuration)
  end

  def test_project_iam_member_fields_reject_default_compute_identities
    configuration = <<~HCL
      resource "google_project_iam_member" "literal_violation" {
        role   = "roles/viewer"
        member = "serviceAccount:589210153874-compute@developer.gserviceaccount.com"
      }

      resource "google_project_iam_binding" "interpolated_violation" {
        role = "roles/viewer"
        members = [
          "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com",
        ]
      }
    HCL

    assert_equal 2, default_compute_project_iam_grants(configuration).size
  end

  def test_commented_project_iam_resource_headers_are_ignored
    configuration = <<~HCL
      # resource "google_project_iam_member" "disabled" {
      #   member = "serviceAccount:589210153874-compute@developer.gserviceaccount.com"
      # }
    HCL

    assert_empty default_compute_project_iam_grants(configuration)
  end

  def test_non_iam_heredocs_do_not_create_phantom_project_iam_resources
    configuration = <<~'HCL'
      locals {
        policy_example = <<-POLICY
          resource "google_project_iam_member" "example" {
            member = "serviceAccount:589210153874-compute@developer.gserviceaccount.com"
          }
        POLICY
      }
    HCL

    assert_empty default_compute_project_iam_grants(configuration)
  end

  def test_project_iam_resources_allow_comments_between_header_tokens
    configuration = <<~HCL
      resource /* generated */ "google_project_iam_member" "violation" {
        member = "serviceAccount:589210153874-compute@developer.gserviceaccount.com"
      }
    HCL

    assert_equal 1, default_compute_project_iam_grants(configuration).size
  end

  def test_project_iam_member_heredocs_reject_default_compute_identities
    configuration = <<~'HCL'
      resource "google_project_iam_member" "member_violation" {
        member = <<-MEMBER
          serviceAccount:589210153874-compute@developer.gserviceaccount.com
        MEMBER
      }

      resource "google_project_iam_binding" "members_violation" {
        members = <<-MEMBERS
          serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com
        MEMBERS
      }
    HCL

    assert_equal 2, default_compute_project_iam_grants(configuration).size
  end

  def test_malformed_terraform_fails_closed_without_raising
    configuration = <<~HCL
      resource "google_project_iam_member" "unterminated" {
        member = "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com"
    HCL

    assert_equal ["malformed Terraform configuration"], default_compute_project_iam_grants(configuration)
  end

  private

  def default_compute_project_iam_grants(configuration)
    tokens, lexical_error = tokenize_hcl(configuration)
    return [MALFORMED_TERRAFORM] if lexical_error

    delimiter_pairs = hcl_delimiter_pairs(tokens)
    return [MALFORMED_TERRAFORM] unless delimiter_pairs

    resources, resource_error = project_iam_resources(tokens, delimiter_pairs)
    return [MALFORMED_TERRAFORM] if resource_error

    resources.each_with_object([]) do |resource, violations|
      member_values = project_iam_member_values(tokens, resource)
      if member_values.any? { |value| default_compute_service_account?(value) }
        violations << %(resource "#{resource[:type]}" "#{resource[:name]}")
      end
    end
  end

  def tokenize_hcl(source)
    source = source.b
    tokens = []
    index = 0

    while index < source.length
      character = source[index]
      following = source[index + 1]

      if character == "\n"
        tokens << HCLToken.new(:newline, character)
        index += 1
      elsif character.match?(/[ \t\r]/)
        index += 1
      elsif character == "#" || (character == "/" && following == "/")
        index = source.index("\n", index) || source.length
      elsif character == "/" && following == "*"
        closing_comment = source.index("*/", index + 2)
        return [tokens, true] unless closing_comment

        source[index...(closing_comment + 2)].count("\n").times do
          tokens << HCLToken.new(:newline, "\n")
        end
        index = closing_comment + 2
      elsif character == '"'
        value, index = read_hcl_quoted_string(source, index)
        return [tokens, true] unless value

        tokens << HCLToken.new(:string, value)
      elsif character == "<" && following == "<"
        value, index = read_hcl_heredoc(source, index)
        return [tokens, true] unless value

        tokens << HCLToken.new(:string, value)
      elsif character.match?(/[A-Za-z_]/)
        identifier_end = index + 1
        identifier_end += 1 while identifier_end < source.length && source[identifier_end].match?(/[A-Za-z0-9_-]/)
        tokens << HCLToken.new(:identifier, source[index...identifier_end])
        index = identifier_end
      else
        tokens << HCLToken.new(:punctuation, character)
        index += 1
      end
    end

    [tokens, false]
  end

  def read_hcl_quoted_string(source, opening_quote)
    value = +""
    index = opening_quote + 1

    while index < source.length
      character = source[index]
      following = source[index + 1]

      if character == "\\" && following
        value << character << following
        index += 2
      elsif character == '"'
        return [value, index + 1]
      elsif character == "\n"
        return [nil, index]
      else
        value << character
        index += 1
      end
    end

    [nil, index]
  end

  def read_hcl_heredoc(source, opening_marker)
    opener = /\A<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*(?:\r\n|\n)/.match(source[opening_marker..-1])
    return [nil, opening_marker] unless opener

    allow_indentation = opener[1] == "-"
    marker = opener[2]
    content_start = opening_marker + opener[0].length
    line_start = content_start

    while line_start <= source.length
      newline = source.index("\n", line_start)
      line_end = newline || source.length
      line = source[line_start...line_end]
      delimiter = if allow_indentation
                    /\A[ \t]*#{Regexp.escape(marker)}[ \t]*\r?\z/.match?(line)
                  else
                    /\A#{Regexp.escape(marker)}[ \t]*\r?\z/.match?(line)
                  end

      if delimiter
        return [source[content_start...line_start], line_end]
      end

      break unless newline

      line_start = newline + 1
    end

    [nil, source.length]
  end

  def hcl_delimiter_pairs(tokens)
    expected_closers = { "{" => "}", "[" => "]", "(" => ")" }
    opening_for = expected_closers.invert
    stack = []
    pairs = {}

    tokens.each_with_index do |token, index|
      next unless token.type == :punctuation

      if expected_closers.key?(token.value)
        stack << [token.value, index]
      elsif opening_for.key?(token.value)
        return nil if stack.empty? || expected_closers[stack.last[0]] != token.value

        _, opening_index = stack.pop
        pairs[opening_index] = index
      end
    end

    stack.empty? ? pairs : nil
  end

  def project_iam_resources(tokens, delimiter_pairs)
    resources = []
    brace_depth = 0
    index = 0

    while index < tokens.length
      token = tokens[index]

      if brace_depth.zero? && token.type == :identifier && token.value == "resource"
        type_index = next_non_newline_token(tokens, index + 1)
        name_index = next_non_newline_token(tokens, type_index + 1) if type_index
        opening_index = next_non_newline_token(tokens, name_index + 1) if name_index
        valid_header = type_index && name_index && opening_index &&
                       tokens[type_index].type == :string && tokens[name_index].type == :string &&
                       punctuation?(tokens[opening_index], "{")
        return [resources, true] unless valid_header

        closing_index = delimiter_pairs[opening_index]
        return [resources, true] unless closing_index

        if PROJECT_IAM_RESOURCE_TYPES.include?(tokens[type_index].value)
          resources << {
            type: tokens[type_index].value,
            name: tokens[name_index].value,
            opening_index: opening_index,
            closing_index: closing_index,
          }
        end
        index = closing_index + 1
        next
      elsif punctuation?(token, "{")
        brace_depth += 1
      elsif punctuation?(token, "}")
        brace_depth -= 1
      end

      index += 1
    end

    [resources, false]
  end

  def project_iam_member_values(tokens, resource)
    values = []
    nested_braces = 0
    index = resource[:opening_index] + 1

    while index < resource[:closing_index]
      token = tokens[index]

      if punctuation?(token, "{")
        nested_braces += 1
      elsif punctuation?(token, "}")
        nested_braces -= 1
      elsif nested_braces.zero? && token.type == :identifier && %w[member members].include?(token.value)
        equals_index = next_non_newline_token(tokens, index + 1)
        if equals_index && punctuation?(tokens[equals_index], "=")
          expression, index = hcl_assignment_expression(tokens, equals_index + 1, resource[:closing_index])
          values.concat(expression.select { |expression_token| expression_token.type == :string }.map(&:value))
          next
        end
      end

      index += 1
    end

    values
  end

  def hcl_assignment_expression(tokens, index, limit)
    expression = []
    delimiters = []
    expected_closers = { "{" => "}", "[" => "]", "(" => ")" }

    while index < limit
      token = tokens[index]
      if token.type == :newline && delimiters.empty?
        if expression.empty?
          index += 1
          next
        end
        break
      end

      if token.type == :punctuation && expected_closers.key?(token.value)
        delimiters << expected_closers[token.value]
      elsif token.type == :punctuation && delimiters.last == token.value
        delimiters.pop
      end

      expression << token
      index += 1
    end

    [expression, index]
  end

  def next_non_newline_token(tokens, index)
    index += 1 while index < tokens.length && tokens[index].type == :newline
    index < tokens.length ? index : nil
  end

  def punctuation?(token, value)
    token.type == :punctuation && token.value == value
  end

  def default_compute_service_account?(value)
    /(?:\d+|\$\{[^}\n]+\})-compute@developer\.gserviceaccount\.com/.match?(value)
  end
end
