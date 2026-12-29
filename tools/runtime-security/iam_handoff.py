"""Fail-closed review of canonical scanner IAM handoff plans and state owners.

Inputs are private `terraform show -json` files. This tool performs no cloud or
state writes and never retries a partially completed handoff.
"""
import argparse
import hashlib
import os
import re
import json
from pathlib import Path


PREFIX = "module.runtime_security_iam."
SHARED_PREFIX = PREFIX + "module.shared_project_iam."
SHARED = "craftedsignal-shared"
PROD = "craftedsignal-prod"
MEMBER = "serviceAccount:sa-runtime-security@craftedsignal-shared.iam.gserviceaccount.com"
READS = {"run.services.list", "run.services.get", "run.revisions.get", "run.jobs.list",
         "run.executions.list", "run.tasks.list", "serviceusage.services.get"}
CLUSTER_READS = {"container.clusters.get", "container.clusters.connect"}
CONDITION = {"title": "runtime-inventory-cluster",
             "description": "Only the configured production cluster; both accepted project identifiers are explicit.",
             "expression": "resource.type == 'container.googleapis.com/Cluster' && resource.name in ['projects/craftedsignal-prod/locations/europe-west1/clusters/craftedsignal-prod', 'projects/589210153874/locations/europe-west1/clusters/craftedsignal-prod']"}
KINDS = {"inventory": "runtimeArtifactInventory", "cluster": "runtimeClusterConnect"}


class Invalid(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def metadata(values, project, kind, is_role, legacy=False):
    require(isinstance(values, dict) and values.get("project") == project, "unexpected_project")
    role_id = KINDS[kind]
    if is_role:
        require(values.get("role_id") == role_id, "unexpected_role")
        permissions = values.get("permissions")
        require(isinstance(permissions, list) and all(isinstance(p, str) for p in permissions), "invalid_permissions")
        allowed = READS if kind == "inventory" else CLUSTER_READS
        actual = set(permissions)
        require(len(permissions) == len(actual) and
                (actual == allowed or (legacy and kind == "inventory" and actual == READS - {"run.services.get"})),
                "unexpected_permissions")
    else:
        require(values.get("role") == "projects/" + project + "/roles/" + role_id and
                values.get("member") == MEMBER, "unexpected_member")
        require(values.get("condition", []) == ([] if kind == "inventory" else [CONDITION]), "unexpected_condition")


def entries(project, prefix):
    result = {}
    for kind in ("inventory", "cluster") if project == PROD else ("inventory",):
        for resource_type in ("google_project_iam_custom_role", "google_project_iam_member"):
            index = "[0]" if kind == "cluster" else ""
            result[prefix + resource_type + "." + kind + index] = (kind, resource_type.endswith("custom_role"))
    return result


def changes(plan):
    require(isinstance(plan, dict) and isinstance(plan.get("resource_changes"), list), "invalid_plan")
    result = {}
    for item in plan["resource_changes"]:
        require(isinstance(item, dict) and isinstance(item.get("address"), str) and
                isinstance(item.get("change"), dict), "invalid_plan_change")
        require(item["address"] not in result, "duplicate_plan_address")
        result[item["address"]] = item
    return result


def no_other_writes(items, expected):
    for address, item in items.items():
        if address not in expected:
            require("importing" not in item["change"] and "previous_address" not in item,
                    "unreviewed_ownership_action")
            actions = item["change"].get("actions")
            require(actions == ["no-op"] or (item.get("mode") == "data" and actions == ["read"]),
                    "unreviewed_plan_action")


def check_shared(plan):
    items = changes(plan)
    expected = set()
    for kind in ("inventory", "cluster"):
        for resource_type in ("google_project_iam_custom_role", "google_project_iam_member"):
            address = PREFIX + resource_type + "." + kind + ('["craftedsignal-prod"]' if kind == "inventory" else "")
            expected.add(address)
            change = items.get(address, {}).get("change", {})
            require(change.get("actions") == ["forget"] and change.get("after") is None, "expected_production_forget")
            metadata(change.get("before"), PROD, kind, resource_type.endswith("custom_role"), legacy=True)
    for address, (kind, is_role) in entries(SHARED, SHARED_PREFIX).items():
        expected.add(address)
        item = items.get(address, {})
        change = item.get("change", {})
        old = address.replace(SHARED_PREFIX, PREFIX) + '["craftedsignal-shared"]'
        require("importing" not in change and item.get("previous_address") == old and change.get("actions") == ["no-op"] and
                change.get("before") == change.get("after"), "expected_shared_move_without_cloud_change")
        metadata(change.get("after"), SHARED, kind, is_role)
    no_other_writes(items, expected)


def resources(state):
    require(isinstance(state, dict) and isinstance(state.get("values"), dict), "invalid_state_show_json")
    root = state["values"].get("root_module", {})
    result = {}
    def visit(module):
        require(isinstance(module, dict), "invalid_state_module")
        for item in module.get("resources", []):
            require(isinstance(item, dict) and isinstance(item.get("address"), str), "invalid_state_resource")
            values = item.get("values", {})
            if values.get("role_id") in KINDS.values() or values.get("role", "").split("/")[-1] in KINDS.values():
                require(item["address"] not in result, "duplicate_state_address")
                result[item["address"]] = values
        for child in module.get("child_modules", []):
            visit(child)
    visit(root)
    return result


def known_owners(state, project, prefix):
    actual = resources(state)
    expected = entries(project, prefix)
    require(set(actual) == set(expected), "unexpected_or_missing_state_owner")
    for address, (kind, is_role) in expected.items():
        metadata(actual[address], project, kind, is_role)


def check_prod(plan, shared_state):
    known_owners(shared_state, SHARED, SHARED_PREFIX)
    check_prod_plan(plan)


def check_prod_plan(plan):
    items = changes(plan)
    expected = entries(PROD, PREFIX)
    for address, (kind, is_role) in expected.items():
        item = items.get(address, {})
        require("previous_address" not in item, "unreviewed_ownership_action")
        change = item.get("change", {})
        role = "projects/" + PROD + "/roles/" + KINDS[kind]
        import_id = role if is_role else PROD + " " + role + " " + MEMBER + (" runtime-inventory-cluster" if kind == "cluster" else "")
        require(change.get("importing", {}).get("id") == import_id, "expected_exact_import_inspect_state_before_retry")
        metadata(change.get("before"), PROD, kind, is_role, legacy=True)
        metadata(change.get("after"), PROD, kind, is_role)
        before, after = dict(change["before"]), dict(change["after"])
        for value in (before, after):
            value.pop("etag", None)  # Provider-computed concurrency metadata.
        if is_role and kind == "inventory" and change.get("actions") == ["update"]:
            old = set(before.pop("permissions")); new = set(after.pop("permissions"))
            require(new - old == {"run.services.get"} and not old - new and before == after,
                    "unexpected_inventory_update")
        else:
            require(change.get("actions") == ["no-op"] and before == after, "unexpected_import_change")
    no_other_writes(items, expected)


def check_complete(shared_state, prod_state):
    known_owners(shared_state, SHARED, SHARED_PREFIX)
    known_owners(prod_state, PROD, PREFIX)


def context_from_environment():
    return {"sha": os.environ.get("GITHUB_SHA", ""),
            "run_id": os.environ.get("GITHUB_RUN_ID", ""),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
            "shared_result": os.environ.get("SCANNER_IAM_SHARED_JOB_RESULT", ""),
            "apply_outcome": os.environ.get("SCANNER_IAM_SHARED_APPLY_OUTCOME", "")}


def validate_context(context):
    require(isinstance(context, dict) and re.fullmatch(r"[0-9a-f]{40}", context.get("sha", "")) and
            re.fullmatch(r"[1-9][0-9]*", context.get("run_id", "")) and
            re.fullmatch(r"[1-9][0-9]*", context.get("run_attempt", "")), "invalid_workflow_context")


def create_receipt(shared_state, context):
    validate_context(context)
    require(context.get("apply_outcome") == "success", "shared_apply_not_successful")
    known_owners(shared_state, SHARED, SHARED_PREFIX)
    encoded = json.dumps(shared_state, sort_keys=True, separators=(",", ":")).encode()
    return {"version": 1, "stage": "shared-detached", "sha": context["sha"],
            "run_id": context["run_id"], "run_attempt": context["run_attempt"],
            "state_sha256": hashlib.sha256(encoded).hexdigest()}


def check_receipt(receipt, context):
    validate_context(context)
    require(context.get("shared_result") == "success", "shared_job_not_successful")
    require(isinstance(receipt, dict) and set(receipt) ==
            {"version", "stage", "sha", "run_id", "run_attempt", "state_sha256"}, "invalid_shared_receipt")
    require(receipt["version"] == 1 and receipt["stage"] == "shared-detached" and
            all(receipt[key] == context[key] for key in ("sha", "run_id", "run_attempt")) and
            isinstance(receipt["state_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", receipt["state_sha256"]),
            "stale_or_mismatched_shared_receipt")


def check_prod_attested(plan, receipt, context):
    # The trusted shared job inspected fresh state. Production verifies its
    # same-run attestation; production does not gain access to the shared state.
    check_receipt(receipt, context)
    check_prod_plan(plan)


def check_production_complete(prod_state, receipt, context):
    check_receipt(receipt, context)
    known_owners(prod_state, PROD, PREFIX)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["shared", "prod", "complete", "receipt", "prod-attested", "production-complete"])
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    context = context_from_environment()
    functions = {"shared": (check_shared, 1), "prod": (check_prod, 2), "complete": (check_complete, 2),
                 "receipt": (lambda state: create_receipt(state, context), 1),
                 "prod-attested": (lambda plan, receipt: check_prod_attested(plan, receipt, context), 2),
                 "production-complete": (lambda state, receipt: check_production_complete(state, receipt, context), 2)}
    check, count = functions[args.stage]
    try:
        require(len(args.files) == count, "incorrect_input_count")
        result = check(*(json.loads(path.read_text()) for path in args.files))
    except (Invalid, OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"status": "rejected", "stage": args.stage,
                          "reason": str(exc) if isinstance(exc, Invalid) else "invalid_input"}))
        raise SystemExit(1)
    print(json.dumps(result if args.stage == "receipt" else {"status": "verified", "stage": args.stage}))


if __name__ == "__main__":
    main()
