"""Exercise the emitted Compute log filter against audit-event fixtures.

This evaluator accepts only the constant filter's comparison/boolean subset of
the Logging query language. Unsupported syntax fails the test instead of being
silently treated as a match. Missing fields never satisfy a comparison.
"""

import copy
import json
from pathlib import Path
import re
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
ACTOR = "cloud-kubernetes-cluster-server@system.gserviceaccount.com"


def compute_filter():
    source = (ROOT / "terraform/modules/monitoring/alerts.tf").read_text()
    resource = source.split(
        'resource "google_monitoring_alert_policy" "compute_config_changes" {', 1
    )[1].split('\nresource "', 1)[0]
    match = re.search(r"filter = <<-EOT\n(.*?)^\s*EOT$", resource, re.M | re.S)
    if not match:
        raise AssertionError("Compute alert must expose its constant log filter")
    return textwrap.dedent(match.group(1))


class LogFilter:
    """Strict parser for constant comparisons, NOT, OR, AND and parentheses."""

    TOKEN = re.compile(r'\s*("(?:[^"\\]|\\.)*"|=~|=|:|\(|\)|[\w.]+)')

    def __init__(self, source):
        self.tokens = []
        offset = 0
        while source[offset:].strip():
            match = self.TOKEN.match(source, offset)
            if not match:
                raise AssertionError("Unsupported Logging filter syntax")
            self.tokens.append(match.group(1))
            offset = match.end()
        self.position = 0
        self.expression = self.parse_and()
        if self.position != len(self.tokens):
            raise AssertionError("Unparsed Logging filter tokens")

    def take(self, expected=None):
        token = self.tokens[self.position]
        self.position += 1
        if expected is not None and token != expected:
            raise AssertionError(f"Expected {expected}, got {token}")
        return token

    def peek(self, token):
        return self.position < len(self.tokens) and self.tokens[self.position] == token

    def parse_and(self):
        # Logging gives OR higher precedence than AND.
        parts = [self.parse_or()]
        while self.peek("AND"):
            self.take("AND")
            parts.append(self.parse_or())
        return lambda event: all(part(event) for part in parts)

    def parse_or(self):
        parts = [self.parse_factor()]
        while self.peek("OR"):
            self.take("OR")
            parts.append(self.parse_factor())
        return lambda event: any(part(event) for part in parts)

    def parse_factor(self):
        if self.peek("NOT"):
            self.take("NOT")
            part = self.parse_factor()
            return lambda event: not part(event)
        if self.peek("("):
            self.take("(")
            part = self.parse_and()
            self.take(")")
            return part
        field, operator, literal = self.take(), self.take(), json.loads(self.take())
        if operator not in ("=", ":", "=~") or not isinstance(literal, str):
            raise AssertionError("Unsupported Logging comparison")

        def compare(event):
            value = event
            for segment in field.split("."):
                if not isinstance(value, dict) or segment not in value:
                    return False
                value = value[segment]
            # These fixtures use strings, with false included to guard coercion.
            value = str(value)
            if operator == "=~":
                return re.search(literal, value) is not None
            if operator == ":":
                return literal.casefold() in value.casefold()
            return value.casefold() == literal.casefold()

        return compare

    def matches(self, event):
        return self.expression(event)


def managed_insert():
    return {
        "resource": {"type": "gce_instance"},
        "protoPayload": {
            "methodName": "v1.compute.instances.insert",
            "authenticationInfo": {"principalEmail": ACTOR},
            "metadata": {
                "isKubernetesControlPlaneVM": "true",
                "parentResource": {"parentResourceType": "gke_cluster"},
            },
        },
    }


class ComputeConfigAlertTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.filter = LogFilter(compute_filter())

    def test_verified_control_plane_insert_does_not_alert(self):
        self.assertFalse(self.filter.matches(managed_insert()))

    def test_other_actors_still_alert_even_with_control_plane_metadata(self):
        for actor in ("operator@example.com", "other@system.gserviceaccount.com", "", ACTOR + ".example.com"):
            with self.subTest(actor=actor):
                event = managed_insert()
                event["protoPayload"]["authenticationInfo"]["principalEmail"] = actor
                self.assertTrue(self.filter.matches(event))

    def test_missing_actor_still_alerts(self):
        event = managed_insert()
        del event["protoPayload"]["authenticationInfo"]
        self.assertTrue(self.filter.matches(event))

    def test_missing_or_false_control_plane_marker_still_alerts(self):
        for marker in (None, "false", False, "", "true-extra"):
            with self.subTest(marker=marker):
                event = managed_insert()
                metadata = event["protoPayload"]["metadata"]
                if marker is None:
                    del metadata["isKubernetesControlPlaneVM"]
                else:
                    metadata["isKubernetesControlPlaneVM"] = marker
                self.assertTrue(self.filter.matches(event))

    def test_missing_or_other_parent_type_still_alerts(self):
        for parent_type in (None, "gce_instance", "gke_cluster-extra", ""):
            with self.subTest(parent_type=parent_type):
                event = managed_insert()
                parent = event["protoPayload"]["metadata"]["parentResource"]
                if parent_type is None:
                    del parent["parentResourceType"]
                else:
                    parent["parentResourceType"] = parent_type
                self.assertTrue(self.filter.matches(event))

    def test_absent_trusted_metadata_still_alerts(self):
        event = managed_insert()
        del event["protoPayload"]["metadata"]
        self.assertTrue(self.filter.matches(event))

    def test_request_or_resource_labels_cannot_supply_trusted_proof(self):
        for location in ("request", "request_labels", "labels", "resource_labels"):
            with self.subTest(location=location):
                event = managed_insert()
                proof = event["protoPayload"].pop("metadata")
                if location == "resource_labels":
                    event["resource"]["labels"] = copy.deepcopy(proof)
                elif location == "request_labels":
                    event["protoPayload"]["request"] = {"labels": copy.deepcopy(proof)}
                else:
                    event["protoPayload"][location] = copy.deepcopy(proof)
                self.assertTrue(self.filter.matches(event))

    def test_request_labels_cannot_override_false_trusted_metadata(self):
        event = managed_insert()
        event["protoPayload"]["request"] = {
            "labels": copy.deepcopy(event["protoPayload"]["metadata"])
        }
        event["protoPayload"]["metadata"]["isKubernetesControlPlaneVM"] = "false"
        self.assertTrue(self.filter.matches(event))

    def test_other_compute_methods_still_alert(self):
        for method in ("delete", "setMachineType", "start", "stop"):
            with self.subTest(method=method):
                event = managed_insert()
                event["protoPayload"]["methodName"] = "v1.compute.instances." + method
                self.assertTrue(self.filter.matches(event))

    def test_other_insert_api_versions_still_alert(self):
        event = managed_insert()
        event["protoPayload"]["methodName"] = "beta.compute.instances.insert"
        self.assertTrue(self.filter.matches(event))

    def test_existing_worker_robot_exception_is_preserved(self):
        event = managed_insert()
        del event["protoPayload"]["metadata"]
        event["protoPayload"]["authenticationInfo"]["principalEmail"] = (
            "service-123@container-engine-robot.iam.gserviceaccount.com"
        )
        self.assertFalse(self.filter.matches(event))

    def test_other_resource_types_and_unselected_methods_do_not_alert(self):
        event = managed_insert()
        event["resource"]["type"] = "k8s_cluster"
        self.assertFalse(self.filter.matches(event))
        event = managed_insert()
        event["protoPayload"]["methodName"] = "v1.compute.instances.get"
        self.assertFalse(self.filter.matches(event))


if __name__ == "__main__":
    unittest.main()
