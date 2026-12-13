"""Evaluate actual mock-planned WIF CEL; no production state or credentials."""

import json
from pathlib import Path
import subprocess
import unittest

import celpy
from celpy.adapter import json_to_cel


ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    "repository_owner_id": "217312886",
    "repository": "CraftedSignal/error-reporting",
    "repository_id": "1314699464",
    "repository_visibility": "public",
    "ref": "refs/heads/main",
    "workflow_ref": "CraftedSignal/error-reporting/.github/workflows/release.yml@refs/heads/main",
    "event_name": "workflow_dispatch",
    "run_id": "49124638184",
}


class WIFConditionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = subprocess.run(
            ["terraform", "test", "-json", "-verbose", "-filter=tests/error_reporting_release.tftest.hcl"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        records = [json.loads(line) for line in result.stdout.splitlines()]
        if result.returncode:
            summaries = [r.get("diagnostic", {}).get("summary", r.get("@message", ""))
                         for r in records if r.get("type") == "diagnostic"]
            raise RuntimeError(f"Terraform mock plan failed: {summaries}")
        cls.programs = {}
        env = celpy.Environment()
        for record in records:
            if record.get("type") != "test_plan":
                continue
            for change in record["test_plan"]["resource_changes"]:
                if change["address"] == "google_iam_workload_identity_pool_provider.github":
                    condition = change["change"]["after"]["attribute_condition"]
                    cls.programs[record["@testrun"]] = env.program(env.compile(condition))
        if set(cls.programs) != {"default_release_trust", "cutover_release_trust"}:
            raise RuntimeError("Both actual rendered trust conditions are required")

    def accepted(self, program, claims):
        activation = json_to_cel({"assertion": claims, "attribute": {"run_id": claims.get("run_id", "missing")}})
        try:
            return bool(program.evaluate(activation))
        except celpy.CELEvalError:
            return False

    def test_exact_canonical_public_main_release_is_admitted(self):
        for name, program in self.programs.items():
            with self.subTest(condition=name):
                self.assertTrue(self.accepted(program, CANONICAL))

    def test_error_reporting_claim_boundaries_are_rejected(self):
        mutations = {
            "owner": {"repository_owner_id": "999999999"},
            "repository ID": {"repository_id": "999999999"},
            "fork": {"repository": "attacker/error-reporting"},
            "private visibility": {"repository_visibility": "private"},
            "tag": {"ref": "refs/tags/v0.2.0"},
            "pull request ref": {"ref": "refs/pull/21/merge"},
            "other workflow": {"workflow_ref": "CraftedSignal/error-reporting/.github/workflows/build.yml@refs/heads/main"},
            "workflow branch": {"workflow_ref": "CraftedSignal/error-reporting/.github/workflows/release.yml@refs/heads/feature"},
            "push": {"event_name": "push"},
            "schedule": {"event_name": "schedule"},
            "pull request": {"event_name": "pull_request"},
            "pull request target": {"event_name": "pull_request_target"},
        }
        for key in CANONICAL.keys() - {"run_id"}:
            mutations[f"missing {key}"] = {key: None}
        for condition, program in self.programs.items():
            for name, mutation in mutations.items():
                claims = CANONICAL | mutation
                claims = {k: v for k, v in claims.items() if v is not None}
                with self.subTest(condition=condition, mutation=name):
                    self.assertFalse(self.accepted(program, claims))

    def test_other_private_repositories_keep_their_existing_boundary(self):
        for name, repo_id in [("infrastructure", "1155322151"), ("platform", "1125331223")]:
            claims = CANONICAL | {"repository": f"CraftedSignal/{name}", "repository_id": repo_id,
                                  "repository_visibility": "private", "event_name": "push"}
            for condition, program in self.programs.items():
                with self.subTest(repository=name, condition=condition):
                    self.assertTrue(self.accepted(program, claims))
                    self.assertFalse(self.accepted(program, claims | {"repository_visibility": "public"}))
                    self.assertFalse(self.accepted(program, claims | {"repository_id": "999999999"}))
                    self.assertFalse(self.accepted(program, claims | {"ref": "refs/tags/v0.2.0"}))

    def test_rebuilt_infrastructure_cutover_and_stale_run_gate_are_preserved(self):
        claims = CANONICAL | {"repository": "CraftedSignal/infrastructure", "repository_id": "1477651392",
                              "repository_visibility": "private", "event_name": "workflow_dispatch"}
        self.assertFalse(self.accepted(self.programs["default_release_trust"], claims))
        program = self.programs["cutover_release_trust"]
        for event in ["push", "workflow_dispatch", "schedule"]:
            self.assertTrue(self.accepted(program, claims | {"event_name": event}))
        for mutation in [{"run_id": "46638290725"}, {"run_id": "missing"},
                         {"event_name": "pull_request"}, {"event_name": "pull_request_target"},
                         {"repository_visibility": "public"}]:
            self.assertFalse(self.accepted(program, claims | mutation))
        self.assertFalse(self.accepted(program, {k: v for k, v in claims.items() if k != "run_id"}))


if __name__ == "__main__":
    unittest.main()
