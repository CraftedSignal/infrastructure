# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "yaml"

class AppDeployAuthorizationTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  CHART_PATH = File.join(ROOT, "k8s/charts/craftedsignal")
  ROLE_PATH = File.join(ROOT, "k8s/rbac/app-deployer-role.yaml")
  ROLE_BINDING_PATH = File.join(ROOT, "k8s/rbac/app-deployer-rolebinding.yaml")
  NAMESPACE_READER_ROLE_PATH = File.join(ROOT, "k8s/rbac/app-deployer-namespace-reader-clusterrole.yaml")
  NAMESPACE_READER_BINDING_PATH = File.join(ROOT, "k8s/rbac/app-deployer-namespace-reader-clusterrolebinding.yaml")
  BOOTSTRAP_PATH = File.join(ROOT, "k8s/admin/bootstrap-app-deployer-rbac.sh")
  WORKFLOW_PATH = File.join(ROOT, ".github/workflows/deploy-app.yml")

  MANAGE_VERBS = %w[get list watch create update patch delete].freeze
  READ_VERBS = %w[get list watch].freeze
  RESOURCE_BY_KIND = {
    ["networking.k8s.io", "NetworkPolicy"] => "networkpolicies",
    ["policy", "PodDisruptionBudget"] => "poddisruptionbudgets",
    ["", "ServiceAccount"] => "serviceaccounts",
    ["", "Service"] => "services",
    ["apps", "Deployment"] => "deployments",
    ["batch", "Job"] => "jobs",
    ["autoscaling", "HorizontalPodAutoscaler"] => "horizontalpodautoscalers",
    ["monitoring.googleapis.com", "PodMonitoring"] => "podmonitorings",
  }.freeze

  def setup
    assert File.exist?(ROLE_PATH), "expected the Terraform-managed app deploy Role at #{ROLE_PATH}"
    assert File.exist?(ROLE_BINDING_PATH), "expected the Terraform-managed app deploy RoleBinding at #{ROLE_BINDING_PATH}"
    assert File.exist?(NAMESPACE_READER_ROLE_PATH), "expected the namespace-reader ClusterRole at #{NAMESPACE_READER_ROLE_PATH}"
    assert File.exist?(NAMESPACE_READER_BINDING_PATH), "expected the namespace-reader ClusterRoleBinding at #{NAMESPACE_READER_BINDING_PATH}"
    @role = YAML.safe_load(File.read(ROLE_PATH))
    @role_binding = YAML.safe_load(File.read(ROLE_BINDING_PATH))
    @namespace_reader_role = YAML.safe_load(File.read(NAMESPACE_READER_ROLE_PATH))
    @namespace_reader_binding = YAML.safe_load(File.read(NAMESPACE_READER_BINDING_PATH))
  end

  def test_every_rendered_chart_kind_is_manageable_by_the_namespace_role
    rendered = render_prod_chart
    resources = rendered.map do |document|
      api_group = document.fetch("apiVersion").split("/").first
      api_group = "" unless document.fetch("apiVersion").include?("/")
      key = [api_group, document.fetch("kind")]
      [api_group, RESOURCE_BY_KIND.fetch(key) { flunk("unmapped rendered kind #{key.inspect}") }]
    end.uniq

    resources.each do |api_group, resource|
      assert_rule_allows(api_group, resource, MANAGE_VERBS)
    end
  end

  def test_helm_state_and_rollout_reads_are_authorized_without_secret_or_rbac_access
    assert_equal "Role", @role.fetch("kind")
    assert_equal "craftedsignal-app-deployer", @role.dig("metadata", "name")
    assert_equal "craftedsignal", @role.dig("metadata", "namespace")
    assert_rule_allows("", "configmaps", MANAGE_VERBS)
    assert_rule_allows("", "pods", READ_VERBS)
    assert_rule_allows("apps", "replicasets", READ_VERBS)

    forbidden_resources = rules.flat_map { |rule| rule.fetch("resources") } & %w[
      secrets
      namespaces
      roles
      rolebindings
      clusterroles
      clusterrolebindings
    ]
    assert_empty forbidden_resources

    rbac_rules = rules.select { |rule| rule.fetch("apiGroups").include?("rbac.authorization.k8s.io") }
    assert_empty rbac_rules

    rules.each do |rule|
      refute_includes rule.fetch("apiGroups"), "*"
      refute_includes rule.fetch("resources"), "*"
      refute_includes rule.fetch("verbs"), "*"
    end
  end

  def test_role_binding_is_namespaced_to_the_production_deploy_identity
    assert_equal "RoleBinding", @role_binding.fetch("kind")
    assert_equal "craftedsignal", @role_binding.dig("metadata", "namespace")
    assert_equal({
      "apiGroup" => "rbac.authorization.k8s.io",
      "kind" => "Role",
      "name" => "craftedsignal-app-deployer",
    }, @role_binding.fetch("roleRef"))
    assert_equal [{
      "apiGroup" => "rbac.authorization.k8s.io",
      "kind" => "User",
      "name" => "sa-app-deploy-prod@craftedsignal-prod.iam.gserviceaccount.com",
    }], @role_binding.fetch("subjects")
  end

  def test_helm_can_read_only_the_named_namespace_through_a_cluster_role
    assert_equal "ClusterRole", @namespace_reader_role.fetch("kind")
    assert_nil @namespace_reader_role.dig("metadata", "namespace")
    assert_equal [{
      "apiGroups" => [""],
      "resources" => ["namespaces"],
      "resourceNames" => ["craftedsignal"],
      "verbs" => ["get"],
    }], @namespace_reader_role.fetch("rules")

    assert_equal "ClusterRoleBinding", @namespace_reader_binding.fetch("kind")
    assert_equal({
      "apiGroup" => "rbac.authorization.k8s.io",
      "kind" => "ClusterRole",
      "name" => "craftedsignal-app-deployer-namespace-reader",
    }, @namespace_reader_binding.fetch("roleRef"))
    assert_equal @role_binding.fetch("subjects"), @namespace_reader_binding.fetch("subjects")
  end

  def test_production_job_uses_the_dedicated_app_deploy_identity
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    steps = workflow.fetch("jobs").fetch("deploy-prod").fetch("steps")
    auth = steps.find { |step| step["name"] == "Authenticate to Google Cloud" }
    refute_nil auth
    assert_equal(
      "sa-app-deploy-prod@${{ secrets.GCP_PROJECT_ID_PROD }}.iam.gserviceaccount.com",
      auth.dig("with", "service_account"),
    )
  end

  def test_production_helm_uses_configmaps_and_an_existing_namespace_with_atomic_rollback
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    steps = workflow.fetch("jobs").fetch("deploy-prod").fetch("steps")
    deploy = steps.find { |step| step["name"] == "Deploy with Helm" }
    refute_nil deploy

    assert_equal "configmap", deploy.dig("env", "HELM_DRIVER")
    terraform = File.read(File.join(ROOT, "terraform/environments/prod/main.tf"))
    providers = terraform.scan(/provider "helm" \{(.*?)\n\}/m).flatten
    application = providers.find { |body| body.match?(/alias\s*=\s*"application"/) } || flunk("missing application Helm provider")
    default = providers.find { |body| !body.match?(/alias\s*=/) } || flunk("missing default Helm provider")
    assert_match(/helm_driver\s*=\s*"configmap"/, application, "Terraform must read the same application history as production CI")
    refute_match(/helm_driver\s*=\s*"configmap"/, default, "other Helm releases retain their existing Secret-backed history")
    release = terraform.match(/resource "helm_release" "craftedsignal" \{(.*?)\n\}/m) || flunk("missing application Helm release")
    assert_match(/provider\s*=\s*helm\.application/, release[1])
    temporal = terraform.match(/resource "helm_release" "temporal" \{(.*?)\n\}/m) || flunk("missing Temporal Helm release")
    refute_match(/provider\s*=\s*helm\.application/, temporal[1])
    command = deploy.fetch("run")
    refute_includes command, "--create-namespace"
    assert_includes command, "--atomic"
    assert_includes command, "--wait"
  end

  def test_production_helm_timeout_exceeds_the_migration_hook_deadline
    workflow = YAML.safe_load(File.read(WORKFLOW_PATH), aliases: true)
    deploy = workflow.dig("jobs", "deploy-prod", "steps").find { |step| step["name"] == "Deploy with Helm" }
    timeout = deploy.fetch("run").match(/--timeout (\d+)([ms])/) || flunk("missing bounded Helm timeout")
    seconds = timeout[1].to_i * (timeout[2] == "m" ? 60 : 1)
    hook = render_prod_chart.find { |document| document["kind"] == "Job" }
    refute_nil hook
    assert_operator seconds, :>, hook.fetch("spec").fetch("activeDeadlineSeconds")
  end

  def test_rbac_bootstrap_requires_an_explicit_administrator_execution
    stdout, stderr, status = Open3.capture3("bash", BOOTSTRAP_PATH, "--help")
    assert status.success?, stderr
    assert_includes stdout, "--execute"
    assert_includes stdout, "administrator"
    assert_includes stdout, "never receives permission to modify RBAC"
  end

  private

  def render_prod_chart
    stdout, stderr, status = Open3.capture3(
      "helm", "template", "craftedsignal", CHART_PATH,
      "--namespace", "craftedsignal",
      "--values", File.join(CHART_PATH, "values.yaml"),
      "--values", File.join(CHART_PATH, "values-prod.yaml"),
    )
    assert status.success?, "helm template failed: #{stderr}"
    YAML.load_stream(stdout).compact
  end

  def rules
    @role.fetch("rules")
  end

  def assert_rule_allows(api_group, resource, expected_verbs)
    rule = rules.find do |candidate|
      candidate.fetch("apiGroups").include?(api_group) && candidate.fetch("resources").include?(resource)
    end
    refute_nil rule, "missing RBAC rule for #{api_group.inspect}/#{resource}"
    expected_verbs.each do |verb|
      assert_includes rule.fetch("verbs"), verb, "#{api_group.inspect}/#{resource} must allow #{verb}"
    end
  end
end
