"""State/plan boundary regressions, specified before the checker implementation."""
import copy
import unittest

import iam_handoff as handoff


PREFIX = "module.runtime_security_iam."
SHARED_PREFIX = PREFIX + "module.shared_project_iam."
MEMBER = "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
READS = ["run.services.list", "run.services.get", "run.revisions.get", "run.jobs.list",
         "run.executions.list", "run.tasks.list", "serviceusage.services.get"]
CONDITION = {"title": "runtime-inventory-cluster",
             "description": "Only the configured production cluster; both accepted project identifiers are explicit.",
             "expression": "resource.type == 'container.googleapis.com/Cluster' && resource.name in ['projects/craftedsignal-prod/locations/europe-west1/clusters/craftedsignal-prod', 'projects/589210153874/locations/europe-west1/clusters/craftedsignal-prod']"}


def value(project, kind):
    role = "runtimeArtifactInventory" if kind == "inventory" else "runtimeClusterConnect"
    return {"project": project, "role_id": role,
            "permissions": list(READS) if kind == "inventory" else ["container.clusters.get", "container.clusters.connect"]}


def member(project, kind):
    role = "runtimeArtifactInventory" if kind == "inventory" else "runtimeClusterConnect"
    return {"project": project, "role": "projects/" + project + "/roles/" + role,
            "member": MEMBER, "condition": [] if kind == "inventory" else [copy.deepcopy(CONDITION)]}


def state(resources):
    return {"values": {"root_module": {"resources": [
        {"address": address, "mode": "managed", "type": "google_project_iam_custom_role" if "custom_role" in address else "google_project_iam_member", "values": values}
        for address, values in resources.items()]}}}


def detached():
    return state({SHARED_PREFIX + "google_project_iam_custom_role.inventory": value("craftedsignal-shared", "inventory"),
                  SHARED_PREFIX + "google_project_iam_member.inventory": member("craftedsignal-shared", "inventory")})


def production():
    return state({PREFIX + "google_project_iam_custom_role.inventory": value("craftedsignal-prod", "inventory"),
                  PREFIX + "google_project_iam_member.inventory": member("craftedsignal-prod", "inventory"),
                  PREFIX + "google_project_iam_custom_role.cluster[0]": value("craftedsignal-prod", "cluster"),
                  PREFIX + "google_project_iam_member.cluster[0]": member("craftedsignal-prod", "cluster")})


def shared_plan():
    changes = []
    for kind in ("inventory", "cluster"):
        for resource_type, values in (("google_project_iam_custom_role", value("craftedsignal-prod", kind)),
                                      ("google_project_iam_member", member("craftedsignal-prod", kind))):
            suffix = '["craftedsignal-prod"]' if kind == "inventory" else ""
            changes.append({"address": PREFIX + resource_type + "." + kind + suffix,
                            "change": {"actions": ["forget"], "before": values, "after": None}})
    for item in detached()["values"]["root_module"]["resources"]:
        changes.append({"address": item["address"],
                        "previous_address": item["address"].replace(SHARED_PREFIX, PREFIX) + '["craftedsignal-shared"]',
                        "change": {"actions": ["no-op"], "before": item["values"], "after": item["values"]}})
    return {"resource_changes": changes}


def prod_plan():
    changes = []
    for item in production()["values"]["root_module"]["resources"]:
        after = copy.deepcopy(item["values"])
        before = copy.deepcopy(after)
        is_role = "custom_role" in item["address"]
        inventory = item["address"].endswith(".inventory")
        if is_role and inventory:
            before["permissions"].remove("run.services.get")
        role = "runtimeArtifactInventory" if inventory else "runtimeClusterConnect"
        import_id = "projects/craftedsignal-prod/roles/" + role
        if not is_role:
            import_id = "craftedsignal-prod " + import_id + " " + MEMBER + ("" if inventory else " runtime-inventory-cluster")
        changes.append({"address": item["address"], "change": {
            "actions": ["update"] if is_role and inventory else ["no-op"],
            "before": before, "after": after, "importing": {"id": import_id}}})
    return {"resource_changes": changes}


class HandoffTests(unittest.TestCase):
    def test_exact_native_handoff_contract_is_accepted(self):
        handoff.check_shared(shared_plan())
        handoff.check_prod(prod_plan(), detached())
        handoff.check_complete(detached(), production())

    def test_shared_deletions_missing_moves_extra_writes_and_wrong_principals_are_rejected(self):
        cases = []
        p = shared_plan(); p["resource_changes"][0]["change"]["actions"] = ["delete"]; cases.append(p)
        p = shared_plan(); p["resource_changes"].pop(); cases.append(p)
        p = shared_plan(); p["resource_changes"][4]["change"]["after"] = dict(value("craftedsignal-shared", "inventory"), permissions=READS + ["run.services.update"]); cases.append(p)
        p = shared_plan(); p["resource_changes"][5]["change"]["after"] = dict(member("craftedsignal-shared", "inventory"), member="serviceAccount:other@reserved.example"); cases.append(p)
        p = shared_plan(); p["resource_changes"].append({"address": "google_project_iam_member.unreviewed", "change": {"actions": ["create"], "after": {}}}); cases.append(p)
        for p in cases:
            with self.subTest(plan=p), self.assertRaises(handoff.Invalid):
                handoff.check_shared(p)

    def test_prod_cannot_start_before_shared_detachment_or_after_ambiguous_partial_adoption(self):
        shared = detached()
        shared["values"]["root_module"]["resources"].append({"address": PREFIX + 'google_project_iam_custom_role.inventory["craftedsignal-prod"]', "type": "google_project_iam_custom_role", "values": value("craftedsignal-prod", "inventory")})
        with self.assertRaises(handoff.Invalid): handoff.check_prod(prod_plan(), shared)
        p = prod_plan(); del p["resource_changes"][0]["change"]["importing"]
        with self.assertRaises(handoff.Invalid): handoff.check_prod(p, detached())
        p = prod_plan(); p["resource_changes"].pop()
        with self.assertRaises(handoff.Invalid): handoff.check_prod(p, detached())

    def test_prod_import_ids_cluster_condition_and_permission_delta_are_exact(self):
        cases = []
        p = prod_plan(); p["resource_changes"][0]["change"]["importing"]["id"] = "projects/other/roles/runtimeArtifactInventory"; cases.append(p)
        p = prod_plan(); p["resource_changes"][3]["change"]["after"]["condition"][0]["expression"] = "true"; cases.append(p)
        p = prod_plan(); p["resource_changes"][0]["change"]["after"]["permissions"].append("run.services.update"); cases.append(p)
        p = prod_plan(); p["resource_changes"][1]["change"]["actions"] = ["delete", "create"]; cases.append(p)
        for p in cases:
            with self.subTest(plan=p), self.assertRaises(handoff.Invalid): handoff.check_prod(p, detached())

    def test_retry_or_completion_requires_known_ownership_in_both_states(self):
        with self.assertRaises(handoff.Invalid): handoff.check_shared({"resource_changes": []})
        with self.assertRaises(handoff.Invalid): handoff.check_complete(detached(), state({}))
        shared = detached(); prod = production()
        shared["values"]["root_module"]["resources"].append(copy.deepcopy(prod["values"]["root_module"]["resources"][0]))
        with self.assertRaises(handoff.Invalid): handoff.check_complete(shared, prod)
        shared = detached(); shared["values"]["root_module"]["resources"].pop()
        with self.assertRaises(handoff.Invalid): handoff.check_complete(shared, production())

    def test_unexpected_noop_imports_and_moves_are_not_ownership_noops(self):
        for extra in ({"importing": {"id": "projects/craftedsignal-shared/roles/runtimeArtifactInventory"}},
                      {"previous_address": "google_project_iam_custom_role.unreviewed"}):
            p = shared_plan()
            item = {"address": "google_project_iam_custom_role.alias", "change": {"actions": ["no-op"], "before": {}, "after": {}}}
            if "importing" in extra: item["change"].update(extra)
            else: item.update(extra)
            p["resource_changes"].append(item)
            with self.subTest(extra=extra), self.assertRaises(handoff.Invalid): handoff.check_shared(p)

    def test_same_run_receipt_requires_applied_shared_state_and_binds_source_run_attempt(self):
        context = {"sha": "a" * 40, "run_id": "123456", "run_attempt": "1", "shared_result": "success", "apply_outcome": "success"}
        receipt = handoff.create_receipt(detached(), context)
        handoff.check_prod_attested(prod_plan(), receipt, context)
        handoff.check_production_complete(production(), receipt, context)
        self.assertNotIn("runtimeArtifactInventory", str(receipt))
        self.assertNotIn(MEMBER, str(receipt))
        for key, bad in (("sha", "b" * 40), ("run_id", "234567"), ("run_attempt", "2"), ("shared_result", "failure")):
            altered = dict(context, **{key: bad})
            with self.subTest(key=key), self.assertRaises(handoff.Invalid): handoff.check_prod_attested(prod_plan(), receipt, altered)
        for outcome in ("failure", "skipped", ""):
            with self.subTest(outcome=outcome), self.assertRaises(handoff.Invalid):
                handoff.create_receipt(detached(), dict(context, apply_outcome=outcome))
        bad = dict(receipt, stage="plan-only")
        with self.assertRaises(handoff.Invalid): handoff.check_prod_attested(prod_plan(), bad, context)
        with self.assertRaises(handoff.Invalid): handoff.check_production_complete(state({}), receipt, context)

    def test_unrelated_changes_are_not_implicitly_approved(self):
        p = prod_plan(); p["resource_changes"].append({"address": "google_storage_bucket.unrelated", "change": {"actions": ["update"], "before": {}, "after": {}}})
        with self.assertRaises(handoff.Invalid): handoff.check_prod(p, detached())
