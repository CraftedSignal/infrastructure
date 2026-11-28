# frozen_string_literal: true
require "minitest/autorun"
require "yaml"

class CiPrivateIdentityInputsTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  INPUTS = {
    "TF_VAR_human_operator_email" => "HUMAN_OPERATOR_EMAIL",
    "TF_VAR_billing_administrator_email" => "BILLING_ADMINISTRATOR_EMAIL",
    "TF_VAR_billing_alert_email" => "BILLING_ALERT_EMAIL",
    "TF_VAR_gmail_delegated_subject" => "GMAIL_DELEGATED_SUBJECT"
  }.freeze

  def test_each_terraform_path_uses_masked_repository_secrets
    workflow = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/deploy-infra.yml")), aliases: true)
    {
      "terraform" => %w[HUMAN_OPERATOR_EMAIL BILLING_ADMINISTRATOR_EMAIL BILLING_ALERT_EMAIL],
      "terraform-prod" => %w[HUMAN_OPERATOR_EMAIL GMAIL_DELEGATED_SUBJECT],
      "drift" => INPUTS.values
    }.each do |job, required|
      environment = workflow.dig("jobs", job, "env")
      INPUTS.each do |input, secret|
        if required.include?(secret)
          assert_equal "${{ secrets.#{secret} }}", environment.fetch(input), "#{job} must mask private identity inputs"
        else
          refute environment.key?(input), "#{job} should receive only the private identity inputs it uses"
        end
      end
    end
  end
end
