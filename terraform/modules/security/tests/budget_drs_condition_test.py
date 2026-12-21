"""Evaluate real mock-planned budget CEL with bounded identity fixtures, offline.

The host functions implement documented exact-match interfaces over explicit
fixture membership. This proves expression composition, not Google's live
organization membership, tag propagation, or native enforcement.
"""
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import unittest

import celpy
from celpy.adapter import json_to_cel
from celpy.celtypes import BoolType

ROOT = Path(__file__).resolve().parents[1]
ORG = "//cloudresourcemanager.googleapis.com/organizations/635318466516"
BILLING = "serviceAccount:billing-budget-alert@system.gserviceaccount.com"
PUBLISHER = "roles/pubsub.publisher"
# Independent classes documented for the verified C01/organization union.
INTERNAL = {
    "user:operator@reserved.example",
    "group:operators@reserved.example",
    "principal://iam.googleapis.com/locations/global/workforcePools/prod/subject/alice",
    "serviceAccount:runtime@craftedsignal-prod.iam.gserviceaccount.com",
    "serviceAccount:service-589210153874@gcp-sa-pubsub.iam.gserviceaccount.com",
    "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-actions/attribute.repository/CraftedSignal/infrastructure",
}


def member_in_set(member, sets):
    if list(map(str, sets)) != [ORG]:
        raise ValueError("Unexpected organization membership request")
    return BoolType(str(member) in INTERNAL)


def exact_match(value, choices):
    return BoolType(str(value) in list(map(str, choices)))


def match_tag(resource, key, value):
    return BoolType(str(resource["key"]) == str(key) and str(resource["value"]) == str(value))


class BudgetDRSConditionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("GOOGLE_", "CLOUDSDK_", "GCLOUD_", "TF_"))}
        environment["GOOGLE_APPLICATION_CREDENTIALS"] = str(ROOT / "must-not-exist.json")
        result = subprocess.run(
            ["terraform", "test", "-json", "-verbose", "-filter=tests/budget_drs.tftest.hcl"],
            cwd=ROOT, capture_output=True, text=True, timeout=120, env=environment,
        )
        if result.returncode:
            raise RuntimeError("Budget DRS mock caller failed; inspect private caller evidence")
        records = [json.loads(line) for line in result.stdout.splitlines()]
        plans = {record["@testrun"]: record["test_plan"] for record in records
                 if record.get("type") == "test_plan"}
        cls.plans = {name: plans[name] for name in (
            "prepared_guards_retain_legacy_restriction",
            "verified_migration_replaces_legacy_only_under_guards",
        )}
        cls.programs = {}
        functions = {"MemberInPrincipalSet": member_in_set,
                     "MemberSubjectMatches": exact_match, "RoleNameMatches": exact_match,
                     "matchTagId": match_tag}
        evaluator = celpy.Environment()
        for name, plan in cls.plans.items():
            custom = plan["output_changes"]["budget_publisher_custom_constraint"]["after"]
            changes = {change["address"]: change["change"]["after"]
                       for change in plan["resource_changes"]}
            managed = changes["google_org_policy_policy.budget_allowed_members[0]"]["spec"][0]["rules"]
            guard = changes["google_org_policy_policy.budget_publisher_guard[0]"]["spec"][0]["rules"]
            if [r["enforce"] for r in managed] != ["FALSE", "TRUE"] or guard[0]["enforce"] != "TRUE":
                raise RuntimeError("The actual planned enforcement composition changed")
            if json.loads(managed[1]["parameters"]) != {"allowedPrincipalSets": [ORG]}:
                raise RuntimeError("The actual default principal set changed")
            cls.programs[name] = (
                evaluator.program(evaluator.compile(custom["condition"]), functions=functions),
                evaluator.program(evaluator.compile(managed[0]["condition"][0]["expression"]), functions=functions),
            )

    def admitted(self, programs, bindings, tag):
        custom, condition = programs
        activation = json_to_cel({"resource": {"bindings": bindings, "key": tag[0], "value": tag[1]}})
        custom_allows = bool(custom.evaluate(activation))
        tagged = bool(condition.evaluate(activation))
        # Default managed org set applies unless the ACTUAL condition selects
        # enforce:false; the independent fixture set supplies membership only.
        default_allows = all(member in INTERNAL for binding in bindings for member in binding["members"])
        return custom_allows and (tagged or default_allows)

    def test_installed_guards_cannot_be_removed_by_disabling_the_feature(self):
        # Real local mock state crosses apply -> plan. A zero-exit second plan
        # would permit deleting the compensating controls after migration.
        with tempfile.TemporaryDirectory(prefix="budget-drs-retirement-") as temporary:
            destination = Path(temporary)
            for source in ROOT.glob("*.tf"):
                shutil.copy2(source, destination / source.name)
            shutil.copy2(ROOT / ".terraform.lock.hcl", destination / ".terraform.lock.hcl")
            shutil.copytree(ROOT / "policies", destination / "policies")
            tests = destination / "tests"
            tests.mkdir()
            header = (ROOT / "tests/budget_drs.tftest.hcl").read_text().split('run "default_')[0]
            fixture = header + '''
run "install_migrated_controls" {
  command = apply
  variables {
    budget_publisher_drs = {
      tag_key_id = "tagKeys/123", tag_value_id = "tagValues/456"
      migration_evidence = {
        enforced_at = "2026-12-21T18:00:00Z", verified_at = "2026-12-21T18:15:00Z"
        sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    }
  }
  plan_options { target = [google_org_policy_policy.allowed_policy_member_domains] }
}
run "disable_must_refuse_guard_destruction" {
  command = plan
  variables { budget_publisher_drs = null }
  plan_options { target = [google_org_policy_policy.allowed_policy_member_domains] }
}
'''
            (tests / "retirement.tftest.hcl").write_text(fixture)
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(("GOOGLE_", "CLOUDSDK_", "GCLOUD_", "TF_"))}
            environment["GOOGLE_APPLICATION_CREDENTIALS"] = str(destination / "must-not-exist.json")
            initialized = subprocess.run(["terraform", "init", "-backend=false", "-input=false", "-lockfile=readonly"],
                                         cwd=destination, env=environment, capture_output=True, timeout=120)
            self.assertEqual(initialized.returncode, 0, "Retirement fixture provider initialization failed")
            result = subprocess.run(["terraform", "test", "-json"], cwd=destination, env=environment,
                                    capture_output=True, text=True, timeout=120)
            records = [json.loads(line) for line in result.stdout.splitlines()]
            diagnostics = [row.get("diagnostic", {}).get("summary") for row in records if row.get("type") == "diagnostic"]
            runs = {row["@testrun"]: row.get("test_run", {}).get("status") for row in records
                    if row.get("type") == "test_run" and row.get("test_run", {}).get("status")}
            self.assertEqual(runs.get("install_migrated_controls"), "pass")
            self.assertIn(runs.get("disable_must_refuse_guard_destruction"), ("error", "fail"))
            self.assertNotEqual(result.returncode, 0, "Disabling installed guards must not produce an executable deletion plan")
            self.assertIn("Instance cannot be destroyed", diagnostics)

    def test_explicit_member_role_and_mixed_binding_boundaries(self):
        internal = "user:operator@reserved.example"
        outside = "serviceAccount:outside@other-project.iam.gserviceaccount.com"
        cases = [
            ([{"role": PUBLISHER, "members": [BILLING]}], False, True),
            ([{"role": "roles/pubsub.editor", "members": [BILLING]}], False, False),
            ([{"role": PUBLISHER + "Extra", "members": [BILLING]}], False, False),
            ([{"role": PUBLISHER, "members": [outside]}], False, False),
            ([{"role": PUBLISHER, "members": ["user:billing-budget-alert@system.gserviceaccount.com"]}], False, False),
            ([{"role": PUBLISHER, "members": [BILLING + ".attacker"]}], False, False),
            ([{"role": PUBLISHER, "members": ["allUsers"]}], False, False),
            ([{"role": PUBLISHER, "members": ["allAuthenticatedUsers"]}], False, False),
            ([{"role": PUBLISHER, "members": [internal, outside]}], False, False),
            ([{"role": PUBLISHER, "members": [internal, BILLING]}], False, True),
            ([{"role": "roles/viewer", "members": [internal]}, {"role": PUBLISHER, "members": [outside]}], False, False),
            ([{"role": "roles/viewer", "members": [internal]}, {"role": PUBLISHER, "members": [BILLING]}], False, True),
            ([{"role": PUBLISHER, "members": [BILLING]}, {"role": "roles/owner", "members": [BILLING]}], False, False),
        ]
        for name, programs in self.programs.items():
            for index, (bindings, untagged, tagged) in enumerate(cases):
                for tag, expected in [(('', ''), untagged), (("tagKeys/123", "tagValues/456"), tagged)]:
                    with self.subTest(plan=name, case=index, tagged=bool(tag[0])):
                        self.assertEqual(self.admitted(programs, bindings, tag), expected)

    def test_all_documented_internal_classes_keep_access(self):
        for name, programs in self.programs.items():
            for member in sorted(INTERNAL):
                for tag in [('', ''), ("tagKeys/123", "tagValues/456")]:
                    with self.subTest(plan=name, member_class=member.split(':', 1)[0], tagged=bool(tag[0])):
                        self.assertTrue(self.admitted(programs, [{"role": "roles/viewer", "members": [member]}], tag))

    def test_wrong_or_missing_permanent_tag_rejects_external_publisher(self):
        for name, programs in self.programs.items():
            for tag in [('', ''), ('tagKeys/999', 'tagValues/456'), ('tagKeys/123', 'tagValues/999')]:
                with self.subTest(plan=name, tag=tag):
                    self.assertFalse(self.admitted(programs, [{"role": PUBLISHER, "members": [BILLING]}], tag))


if __name__ == "__main__":
    unittest.main()
