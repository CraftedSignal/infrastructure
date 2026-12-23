"""Evaluate the additive Kubernetes policy union from Helm, Terraform and YAML.

No cluster access: selector and named-port matching use synthetic endpoints.
Terraform expressions are not evaluated; only the existing namespace/SQL address
references are substituted, and every other expression fails closed in tests.
"""
import copy
import ipaddress
import json
from pathlib import Path
import subprocess
import unittest

import hcl2
import yaml

ROOT = Path(__file__).resolve().parents[2]
KEYS = dict(pod_selector="podSelector", namespace_selector="namespaceSelector",
            ip_block="ipBlock", match_labels="matchLabels",
            match_expressions="matchExpressions", policy_types="policyTypes")
LIST_KEYS = {"ingress", "egress", "ports", "from", "to", "match_expressions", "policy_types", "values"}


def normalize(value, key=None):
    if isinstance(value, list):
        if key in LIST_KEYS:
            if len(value) == 1 and isinstance(value[0], list):
                value = value[0]
            return [normalize(x) for x in value]
        return normalize(value[0]) if len(value) == 1 else [normalize(x) for x in value]
    if isinstance(value, dict):
        return {KEYS.get(normalize(k), normalize(k)): normalize(v, normalize(k)) for k, v in value.items()
                if not k.startswith("__")}
    if isinstance(value, str) and value.startswith('"') and value.endswith('"'):
        return json.loads(value)
    return value


def endpoint(namespace, labels=None, ip="10.24.0.7", ports=None):
    return dict(namespace=namespace, labels=labels or {}, ip=ip, ports=ports or {})


def labels_match(selector, labels):
    if not all(labels.get(k) == v for k, v in selector.get("matchLabels", {}).items()):
        return False
    for exp in selector.get("matchExpressions", []):
        key, op, values = exp["key"], exp["operator"], exp.get("values", [])
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and labels.get(key) in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def peer_match(peer, other, namespace):
    if "ipBlock" in peer:
        block = peer["ipBlock"]
        return (ipaddress.ip_address(other["ip"]) in ipaddress.ip_network(block["cidr"])
                and not any(ipaddress.ip_address(other["ip"]) in ipaddress.ip_network(c)
                            for c in block.get("except", [])))
    if "namespaceSelector" in peer:
        if not labels_match(peer["namespaceSelector"], {"kubernetes.io/metadata.name": other["namespace"]}):
            return False
    elif other["namespace"] != namespace:
        return False
    return labels_match(peer.get("podSelector", {}), other["labels"])


def allows(policies, subject, other, port, direction="egress", protocol="TCP"):
    selected = [p for p in policies if p["metadata"].get("namespace") == subject["namespace"]
                and labels_match(p["spec"]["podSelector"], subject["labels"])
                and direction.capitalize() in p["spec"]["policyTypes"]]
    if not selected:
        return True  # Kubernetes leaves unselected pods unisolated.
    destination = other if direction == "egress" else subject
    for policy in selected:
        for rule in policy["spec"].get(direction, []):
            peers = rule.get("to" if direction == "egress" else "from")
            if peers and not any(peer_match(p, other, subject["namespace"]) for p in peers):
                continue
            ports = rule.get("ports")
            if not ports or any(p.get("protocol", "TCP") == protocol and
                                ("port" not in p or str(p["port"]) == str(port) or
                                 destination["ports"].get(p["port"]) == port)
                                for p in ports):
                return True
    return False


class WorkloadNetworkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        chart = ROOT / "k8s/charts/craftedsignal"
        docs = list(yaml.safe_load_all(subprocess.check_output([
            "helm", "template", "craftedsignal", str(chart), "-f", str(chart / "values-prod.yaml")], text=True)))
        cls.app_policies = [d for d in docs if d and d["kind"] == "NetworkPolicy"]
        for p in cls.app_policies:
            p["metadata"]["namespace"] = "craftedsignal"
        cls.workloads = {d["metadata"]["name"]: endpoint("craftedsignal", d["spec"]["template"]["metadata"]["labels"])
                         for d in docs if d and d["kind"] in ("Deployment", "Job")}
        cls.temporal_policies = []
        with (ROOT / "terraform/environments/prod/main.tf").open() as source:
            resources = hcl2.load(source)["resource"]
        for resource in resources:
            resource = normalize(resource)
            for name, body in resource.get("kubernetes_network_policy_v1", {}).items():
                if name.startswith("temporal_"):
                    body["metadata"]["namespace"] = "temporal-system"
                    body = yaml.safe_load(yaml.safe_dump(body).replace(
                        "${module.platform.cloudsql_private_ip_address}", "10.98.0.2"))
                    cls.temporal_policies.append(body)
        if len(cls.temporal_policies) != 8:
            raise AssertionError("Expected all eight Terraform Temporal policies; parser or source changed")
        cls.temporal_policies.append(yaml.safe_load((ROOT / "k8s/temporal/cloudsql-proxy-netpol.yaml").read_text()))
        cls.servers = {}
        for component, rpc, member in [("frontend", 7233, 6933), ("history", 7234, 6934),
                                       ("matching", 7235, 6935), ("worker", None, 6939)]:
            ports = {"membership": member}
            if rpc:
                ports["rpc"] = rpc
            cls.servers[component] = endpoint("temporal-system", {
                "app.kubernetes.io/name": "temporal", "app.kubernetes.io/instance": "temporal",
                "app.kubernetes.io/component": component}, ports=ports)
        cls.proxy = endpoint("temporal-system", {"app.kubernetes.io/name": "cloudsql-proxy"})

    def test_unlabeled_and_unrelated_app_pods_are_isolated_in_both_directions(self):
        for labels in [{}, {"app": "unrelated"}]:
            pod = endpoint("craftedsignal", labels)
            for direction in ["ingress", "egress"]:
                self.assertFalse(allows(self.app_policies, pod, endpoint("internet", ip="8.8.8.8"), 443, direction))

    def test_app_worker_and_migration_dependencies_survive_namespace_deny(self):
        for name in ["craftedsignal", "craftedsignal-worker", "craftedsignal-migrate"]:
            pod = self.workloads[name]
            for ip, port in [("8.8.8.8", 443), ("10.50.0.5", 443), ("10.98.0.2", 5432),
                             ("10.98.0.2", 3307), ("169.254.169.254", 80)]:
                self.assertTrue(allows(self.app_policies, pod, endpoint("external", ip=ip), port), (name, ip, port))
            self.assertTrue(allows(self.app_policies, pod, self.servers["frontend"], 7233))
            self.assertFalse(allows(self.app_policies, pod, endpoint("craftedsignal"), 22))
            self.assertFalse(allows(self.app_policies, pod, self.proxy, 7233))

    def test_dns_is_only_cluster_resolvers(self):
        for policies, pod in [(self.app_policies, self.workloads["craftedsignal"]),
                              (self.temporal_policies, self.servers["frontend"]),
                              (self.temporal_policies, self.proxy)]:
            for protocol in ["TCP", "UDP"]:
                self.assertTrue(allows(policies, pod, endpoint("kube-system", ip="169.254.20.10"), 53, protocol=protocol))
                self.assertTrue(allows(policies, pod, endpoint("kube-system", ip="10.8.0.10"), 53, protocol=protocol))
                self.assertTrue(allows(policies, pod, endpoint("kube-system", {"k8s-app": "kube-dns"}), 53, protocol=protocol))
                self.assertFalse(allows(policies, pod, endpoint("internet", ip="8.8.8.8"), 53, protocol=protocol))

    def test_temporal_server_rpc_and_membership_only(self):
        for src in self.servers.values():
            for dst in self.servers.values():
                for port in dst["ports"].values():
                    self.assertTrue(allows(self.temporal_policies, src, dst, port), (src, dst, port))
                    self.assertTrue(allows(self.temporal_policies, dst, src, port, "ingress"))
                for port in [22, 443, 5432, 7243, 9090]:
                    self.assertFalse(allows(self.temporal_policies, src, dst, port), port)
                    self.assertFalse(allows(self.temporal_policies, dst, src, port, "ingress"), port)
            for port in [7233, 6933, 9090]:
                self.assertFalse(allows(self.temporal_policies, src, self.proxy, port))
                self.assertFalse(allows(self.temporal_policies, src, endpoint("temporal-system"), port))

    def test_temporal_named_ingress_ports_exist_on_every_selected_server(self):
        # An unresolved name grants no traffic, but Cilium warns for each selected
        # endpoint. Workers have membership/metrics and no RPC container port.
        for policy in self.temporal_policies:
            for component, server in self.servers.items():
                if not labels_match(policy["spec"]["podSelector"], server["labels"]):
                    continue
                for rule in policy["spec"].get("ingress", []):
                    for port in rule.get("ports", []):
                        name = str(port.get("port", ""))
                        if name and not name.isdigit():
                            self.assertIn(name, server["ports"],
                                          (policy["metadata"]["name"], component, name))

    def test_temporal_rpc_split_preserves_previous_effective_traffic(self):
        current_internal = next(p for p in self.temporal_policies
                                if p["metadata"]["name"] == "allow-temporal-internal")
        self.assertEqual(current_internal.get("depends_on"),
                         "${kubernetes_network_policy_v1.temporal_allow_rpc}")
        previous = copy.deepcopy([p for p in self.temporal_policies
                                  if p["metadata"]["name"] != "allow-temporal-rpc"])
        internal = next(p for p in previous if p["metadata"]["name"] == "allow-temporal-internal")
        # The previous policy selected all four components for both named ports.
        # Reconstruct that ingress independently of the new split's selectors.
        peers = {"matchLabels": {"app.kubernetes.io/name": "temporal",
                                  "app.kubernetes.io/instance": "temporal"},
                 "matchExpressions": [{"key": "app.kubernetes.io/component", "operator": "In",
                                       "values": ["frontend", "history", "matching", "worker"]}]}
        internal["spec"]["podSelector"] = peers
        internal["spec"]["ingress"] = [{"from": [{"podSelector": peers}],
                                        "ports": [{"protocol": "TCP", "port": "rpc"},
                                                  {"protocol": "TCP", "port": "membership"}]}]
        # Terraform creates the replacement RPC grant before updating the old
        # policy, so the intermediate union must preserve traffic too.
        staged = previous + [next(p for p in self.temporal_policies
                                  if p["metadata"]["name"] == "allow-temporal-rpc")]
        endpoints = list(self.servers.values())
        # Exercise incorrect release/name/component and namespace, not just peers
        # whose ingress is expected to succeed.
        for field, value in [("app.kubernetes.io/name", "unrelated"),
                             ("app.kubernetes.io/instance", "other-release"),
                             ("app.kubernetes.io/component", "unknown")]:
            pod = copy.deepcopy(self.servers["frontend"])
            pod["labels"][field] = value
            endpoints.append(pod)
        endpoints.extend([endpoint("temporal-system"),
                          endpoint("other-namespace", self.servers["frontend"]["labels"],
                                   ports=self.servers["frontend"]["ports"])])
        ports = {22, 443, 5432, 7239, 7243, 9090}
        ports.update(port for server in self.servers.values() for port in server["ports"].values())
        for subject in endpoints:
            for other in endpoints:
                for direction in ["ingress", "egress"]:
                    for protocol in ["TCP", "UDP"]:
                        for port in ports:
                            self.assertEqual(
                                allows(self.temporal_policies, subject, other, port, direction, protocol),
                                allows(previous, subject, other, port, direction, protocol),
                                (subject, other, direction, protocol, port))
                            self.assertEqual(
                                allows(staged, subject, other, port, direction, protocol),
                                allows(previous, subject, other, port, direction, protocol),
                                ("create-before-update", subject, other, direction, protocol, port))

    def test_temporal_proxy_only_database_clients_and_expected_egress(self):
        schema = endpoint("temporal-system", {"app.kubernetes.io/name": "temporal-schema-update"})
        for client in [*self.servers.values(), schema]:
            self.assertTrue(allows(self.temporal_policies, client, self.proxy, 5432))
            self.assertTrue(allows(self.temporal_policies, self.proxy, client, 5432, "ingress"))
        for client in [endpoint("temporal-system"), endpoint("temporal-system", {"app.kubernetes.io/instance": "temporal"})]:
            self.assertFalse(allows(self.temporal_policies, self.proxy, client, 5432, "ingress"))
        for ip, port, expected in [("10.98.0.2", 3307, True), ("169.254.169.254", 80, True),
                                   ("10.50.0.5", 443, False), ("8.8.8.8", 22, False)]:
            self.assertEqual(allows(self.temporal_policies, self.proxy, endpoint("external", ip=ip), port), expected)

    def test_app_temporal_access_is_only_frontend_from_runtime_labels(self):
        for name in ["craftedsignal", "craftedsignal-worker"]:
            for component, server in self.servers.items():
                self.assertEqual(allows(self.temporal_policies, server, self.workloads[name], 7233, "ingress"), component == "frontend")
        self.assertFalse(allows(self.temporal_policies, self.servers["frontend"], endpoint("craftedsignal"), 7233, "ingress"))

    def test_maintenance_job_and_monitoring_dependencies(self):
        job = yaml.safe_load((ROOT / "k8s/base/vacuum-analyze-job.yaml").read_text())
        pod = endpoint("craftedsignal", job["spec"]["template"]["metadata"]["labels"])
        for ip, port in [("10.98.0.2", 3307), ("8.8.8.8", 443), ("169.254.169.254", 80)]:
            self.assertTrue(allows(self.app_policies, pod, endpoint("external", ip=ip), port))
        self.assertFalse(allows(self.app_policies, pod, endpoint("craftedsignal"), 22))
        self.assertFalse(allows(self.app_policies, pod, endpoint("external", ip="10.50.0.5"), 443))
        collector = endpoint("gke-gmp-system", {"app.kubernetes.io/name": "collector"})
        impostor = endpoint("gke-gmp-system")
        for server in [*self.servers.values(), self.proxy]:
            self.assertTrue(allows(self.temporal_policies, server, collector, 9090, "ingress"))
            self.assertFalse(allows(self.temporal_policies, server, impostor, 9090, "ingress"))


if __name__ == "__main__":
    unittest.main()
