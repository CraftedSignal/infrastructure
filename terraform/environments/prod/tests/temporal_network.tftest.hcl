mock_provider "google" { override_during = plan }
mock_provider "random" { override_during = plan }
mock_provider "kubernetes" { override_during = plan }
mock_provider "helm" { override_during = plan }
mock_provider "helm" {
  alias           = "application"
  override_during = plan
}
mock_provider "cloudflare" { override_during = plan }
mock_provider "time" { override_during = plan }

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

run "temporal_egress_resolves_ports_without_global_name_collisions" {
  command = plan
  plan_options {
    target = [kubernetes_network_policy_v1.temporal_allow_internal]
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
      toset([for port in kubernetes_network_policy_v1.temporal_allow_internal.spec[0].ingress[0].ports : port.port]) == toset(["rpc", "membership"]) &&
      kubernetes_network_policy_v1.temporal_allow_internal.spec[0].pod_selector[0].match_labels["app.kubernetes.io/instance"] == "temporal"
    )
    error_message = "The internal ingress and release scope must remain unchanged."
  }
}
