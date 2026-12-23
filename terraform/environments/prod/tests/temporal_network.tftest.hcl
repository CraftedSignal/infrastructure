# Keep Google's real schema; mocked providers do not support ephemeral types.
# The inputs-module override below prevents credential and secret reads.
mock_provider "random" { override_during = plan }
mock_provider "kubernetes" { override_during = plan }
mock_provider "helm" { override_during = plan }
mock_provider "helm" {
  alias           = "application"
  override_during = plan
}
mock_provider "cloudflare" { override_during = plan }
mock_provider "time" { override_during = plan }

# Provider mocks cannot evaluate ephemeral resource types. These inputs are
# unrelated to the two policy resources under test and must never be fetched.
override_module {
  target = module.ephemeral_inputs
  outputs = {
    google_access_token           = "unused-test-token"
    slack_webhook_token           = "unused-test-token"
    error_reporting_slack_webhook = "unused-test-token"
  }
}

override_data {
  target = data.google_project.current
  values = { number = "123456789012" }
}

variables {
  human_operator_email    = "operator@reserved.example"
  gmail_delegated_subject = "mailer@reserved.example"
  cloudflare_api_token    = "unused-test-token"
}

override_resource {
  target = kubernetes_namespace_v1.temporal
  values = { id = "temporal-system" }
}
override_resource {
  target = kubernetes_network_policy_v1.temporal_allow_internal
  values = { id = "temporal-system/allow-temporal-internal" }
}
override_resource {
  target = kubernetes_network_policy_v1.temporal_allow_rpc
  values = { id = "temporal-system/allow-temporal-rpc" }
}

run "temporal_egress_resolves_ports_without_global_name_collisions" {
  command = plan
  plan_options {
    target = [kubernetes_network_policy_v1.temporal_allow_internal, kubernetes_network_policy_v1.temporal_allow_rpc]
  }

  assert {
    condition     = length(kubernetes_network_policy_v1.temporal_allow_internal.spec[0].egress) == 4
    error_message = "Temporal peer egress must use a separate numeric port rule for each destination component."
  }

  assert {
    condition = alltrue([
      for component, ports in {
        frontend = toset(["6933", "7233"])
        history  = toset(["6934", "7234"])
        matching = toset(["6935", "7235"])
        worker   = toset(["6939"])
        } : anytrue([
          for rule in kubernetes_network_policy_v1.temporal_allow_internal.spec[0].egress : (
            try(rule.to[0].pod_selector[0].match_labels["app.kubernetes.io/component"], "") == component &&
            rule.to[0].pod_selector[0].match_labels["app.kubernetes.io/name"] == "temporal" &&
            rule.to[0].pod_selector[0].match_labels["app.kubernetes.io/instance"] == "temporal" &&
            length(rule.to[0].namespace_selector) == 0 &&
            toset([for port in rule.ports : port.port]) == ports &&
            alltrue([for port in rule.ports : port.protocol == "TCP"])
          )
      ])
    ])
    error_message = "Allow only each Temporal component's exact TCP RPC/membership ports within the existing namespace and release selectors; Cilium skips conflicting named egress ports."
  }

  assert {
    condition = (
      toset(kubernetes_network_policy_v1.temporal_allow_internal.spec[0].policy_types) == toset(["Ingress", "Egress"]) &&
      length(kubernetes_network_policy_v1.temporal_allow_internal.spec[0].ingress) == 1 &&
      length(kubernetes_network_policy_v1.temporal_allow_internal.spec[0].ingress[0].ports) == 1 &&
      kubernetes_network_policy_v1.temporal_allow_internal.spec[0].ingress[0].ports[0].port == "membership" &&
      kubernetes_network_policy_v1.temporal_allow_internal.spec[0].ingress[0].ports[0].protocol == "TCP"
    )
    error_message = "All Temporal servers retain membership ingress; workers must not be selected for an absent RPC named port."
  }

  assert {
    condition = (
      toset(kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].policy_types) == toset(["Ingress"]) &&
      length(kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].egress) == 0 &&
      length(kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].ingress) == 1 &&
      length(kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].ingress[0].ports) == 1 &&
      kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].ingress[0].ports[0].port == "rpc" &&
      kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].ingress[0].ports[0].protocol == "TCP"
    )
    error_message = "The separate RPC policy grants only named TCP RPC ingress and cannot affect egress."
  }

  assert {
    condition = alltrue([
      for selector, components in {
        internal_destination = toset(["frontend", "history", "matching", "worker"])
        internal_source      = toset(["frontend", "history", "matching", "worker"])
        rpc_destination      = toset(["frontend", "history", "matching"])
        rpc_source           = toset(["frontend", "history", "matching", "worker"])
        } : alltrue([
          for value in [
            selector == "internal_destination" ? kubernetes_network_policy_v1.temporal_allow_internal.spec[0].pod_selector[0] :
            selector == "internal_source" ? kubernetes_network_policy_v1.temporal_allow_internal.spec[0].ingress[0].from[0].pod_selector[0] :
            selector == "rpc_destination" ? kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].pod_selector[0] :
            kubernetes_network_policy_v1.temporal_allow_rpc.spec[0].ingress[0].from[0].pod_selector[0]
            ] : (
            length(value.match_labels) == 2 &&
            value.match_labels["app.kubernetes.io/name"] == "temporal" &&
            value.match_labels["app.kubernetes.io/instance"] == "temporal" &&
            length(value.match_expressions) == 1 &&
            value.match_expressions[0].key == "app.kubernetes.io/component" &&
            value.match_expressions[0].operator == "In" &&
            toset(value.match_expressions[0].values) == components
          )
      ])
    ])
    error_message = "Membership stays on all four servers, RPC selects only RPC-serving destinations, and both retain the same four source peers and exact release labels."
  }

  assert {
    condition = alltrue([
      for policy in [kubernetes_network_policy_v1.temporal_allow_internal, kubernetes_network_policy_v1.temporal_allow_rpc] : (
        length(policy.spec[0].ingress[0].from) == 1 &&
        length(policy.spec[0].ingress[0].from[0].namespace_selector) == 0 &&
        length(policy.spec[0].ingress[0].from[0].ip_block) == 0
      )
    ])
    error_message = "Internal ingress must stay in the Temporal namespace, without additional peer alternatives."
  }
}
