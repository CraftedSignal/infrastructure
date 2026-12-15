#!/usr/bin/env python3
"""The production Terraform role must cover every Compute resource the stack declares.

A plan refreshes every managed resource. One resource type without its read
permission fails the whole production plan, which blocks every later deploy.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRODUCTION = ROOT / "terraform/environments/prod"
ROLE = ROOT / "terraform/modules/security/terraform_provisioner.tf"

# Terraform resource type -> (Compute permission family, permissions Terraform
# needs to create, refresh and destroy that type). Sub-resources are changed
# through their parent, so they need the parent's read and update permission.
OBJECT = ("create", "delete", "get")
COMPUTE_TYPES = {
    "google_compute_address": ("compute.addresses", OBJECT),
    "google_compute_backend_service": ("compute.backendServices", OBJECT),
    "google_compute_disk_resource_policy_attachment": ("compute.disks", ("get", "addResourcePolicies", "removeResourcePolicies")),
    "google_compute_firewall": ("compute.firewalls", OBJECT),
    "google_compute_global_address": ("compute.globalAddresses", OBJECT),
    "google_compute_global_forwarding_rule": ("compute.globalForwardingRules", OBJECT),
    "google_compute_managed_ssl_certificate": ("compute.sslCertificates", OBJECT),
    "google_compute_network": ("compute.networks", OBJECT),
    "google_compute_project_metadata_item": ("compute.projects", ("get", "setCommonInstanceMetadata")),
    "google_compute_region_network_endpoint_group": ("compute.regionNetworkEndpointGroups", OBJECT),
    "google_compute_resource_policy": ("compute.resourcePolicies", OBJECT),
    "google_compute_router": ("compute.routers", OBJECT),
    "google_compute_router_nat": ("compute.routers", ("get", "update")),
    "google_compute_security_policy": ("compute.securityPolicies", OBJECT),
    "google_compute_ssl_policy": ("compute.sslPolicies", OBJECT),
    "google_compute_subnetwork": ("compute.subnetworks", OBJECT),
    # A forwarding rule that targets a proxy needs "use" on it, and replacing
    # the proxy's URL map in place needs "setUrlMap".
    "google_compute_target_http_proxy": ("compute.targetHttpProxies", OBJECT + ("setUrlMap", "use")),
    "google_compute_target_https_proxy": ("compute.targetHttpsProxies", OBJECT + ("setUrlMap", "use")),
    "google_compute_url_map": ("compute.urlMaps", OBJECT),
}

MODULE_SOURCE = re.compile(r'^\s*source\s*=\s*"(\.{1,2}/[^"]+)"', re.MULTILINE)
COMPUTE_RESOURCE = re.compile(r'^resource\s+"(google_compute_[a-z0-9_]+)"', re.MULTILINE)


def production_stack_directories():
    """The production root and every local module it reaches."""
    pending, seen = [PRODUCTION], set()
    while pending:
        directory = pending.pop().resolve()
        if directory in seen:
            continue
        seen.add(directory)
        for path in directory.glob("*.tf"):
            for source in MODULE_SOURCE.findall(path.read_text()):
                pending.append(directory / source)
    return sorted(seen)


def declared_compute_types():
    declared = {}
    for directory in production_stack_directories():
        for path in sorted(directory.glob("*.tf")):
            for resource_type in COMPUTE_RESOURCE.findall(path.read_text()):
                declared.setdefault(resource_type, str(path.relative_to(ROOT)))
    return declared


def role_permissions():
    source = ROLE.read_text().split('resource "google_project_iam_custom_role"', 1)[0]
    return set(re.findall(r'"([a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)+)"', source))


class TerraformProvisionerComputeCoverageTest(unittest.TestCase):
    def test_production_stack_is_found_through_its_module_calls(self):
        directories = {str(path.relative_to(ROOT)) for path in production_stack_directories()}
        self.assertIn("terraform/environments/prod", directories)
        self.assertIn("terraform/modules/feed-notifier", directories)
        self.assertIn("google_compute_target_http_proxy", declared_compute_types())

    def test_every_declared_compute_type_has_reviewed_permissions(self):
        unknown = {kind: path for kind, path in declared_compute_types().items() if kind not in COMPUTE_TYPES}
        self.assertEqual(unknown, {}, "Add the Compute permissions these resource types need to COMPUTE_TYPES and to the provisioner role")

    def test_role_can_create_refresh_and_destroy_every_declared_compute_type(self):
        granted = role_permissions()
        missing = {}
        for kind, path in declared_compute_types().items():
            family, verbs = COMPUTE_TYPES.get(kind, (None, ()))
            absent = sorted(f"{family}.{verb}" for verb in verbs if f"{family}.{verb}" not in granted)
            if absent:
                missing[kind] = {"declared_in": path, "missing": absent}
        self.assertEqual(missing, {}, "The production Terraform role cannot manage these declared resource types")


if __name__ == "__main__":
    unittest.main()
