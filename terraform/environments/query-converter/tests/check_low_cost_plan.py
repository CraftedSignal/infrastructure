#!/usr/bin/env python3
"""Assert that every mocked plan is free of a separately provisioned paid edge."""
import json
from pathlib import Path
import subprocess


def main():
    root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        ["terraform", "test", "-json", "-verbose"], cwd=root,
        check=True, capture_output=True, text=True,
    )
    plans = [entry["test_plan"] for line in result.stdout.splitlines()
             if (entry := json.loads(line)).get("type") == "test_plan"]
    assert len(plans) == 3, "Expected bootstrap, enabled and rejected-tag mock plans"
    for plan, expected_count in zip(plans, [22, 25, 22]):
        changes = plan["resource_changes"]
        assert len(changes) == expected_count, "Mock resource count changed; review scope and update documented counts"
        forbidden = [change["address"] for change in changes
                     if change["type"].startswith("google_compute_")
                     or change["type"].startswith("cloudflare_")]
        assert not forbidden, f"Unexpected paid edge/proxy resources: {forbidden}"
        project = next(change["change"]["after"] for change in changes
                       if change["address"] == "google_project.reporting")
        bucket = next(change["change"]["after"] for change in changes
                      if change["address"] == "google_storage_bucket.reports")
        assert bucket["project"] == project["project_id"]
        assert bucket["name"] == f"{project['project_id']}-reports"
        assert bucket["location"] == "EUROPE-WEST1" and bucket["storage_class"] == "STANDARD"
        assert bucket["uniform_bucket_level_access"] and bucket["public_access_prevention"] == "enforced"
        assert not bucket["force_destroy"] and not bucket["versioning"][0]["enabled"]
        assert bucket["soft_delete_policy"][0]["retention_duration_seconds"] == 0
        assert len(bucket["lifecycle_rule"]) == 1
        assert bucket["lifecycle_rule"][0]["condition"][0]["age"] == 30
        assert bucket["lifecycle_rule"][0]["action"][0]["type"] == "Delete"
        collector = next(change["change"]["after"] for change in changes
                         if change["address"] == "google_service_account.collector")
        readers = {change["change"]["after"]["member"] for change in changes
                   if change["type"] == "google_logging_log_view_iam_member"}
        assert f"serviceAccount:{collector['email']}" not in readers, "Collector must remain create-only"
        expected_grants = {(f"serviceAccount:{collector['email']}", "roles/storage.objectCreator")}
        expected_grants |= {(reader, "roles/storage.objectViewer") for reader in readers}
        object_grants = [change for change in changes
                         if change["type"].startswith("google_storage_bucket_iam_")]
        assert all(change["type"] == "google_storage_bucket_iam_member" for change in object_grants)
        assert all(change["change"]["after"]["bucket"] == bucket["name"] for change in object_grants)
        assert {(change["change"]["after"]["member"], change["change"]["after"]["role"])
                for change in object_grants} == expected_grants, "Unexpected raw report object IAM grant"
        assert not any(change["change"]["after"]["role"].startswith("roles/storage.")
                       for change in changes if change["type"] == "google_project_iam_member"), "No project-wide storage roles"
        for change in changes:
            if change["type"] != "google_cloud_run_v2_service":
                continue
            template = change["change"]["after"]["template"][0]
            assert template["max_instance_request_concurrency"] == 1, "One native parse per instance"
            assert template["scaling"][0]["min_instance_count"] == 0
            assert template["scaling"][0]["max_instance_count"] == 1
            assert template["timeout"] == "15s"
            assert template["containers"][0]["resources"][0]["limits"] == {"cpu": "1", "memory": "256Mi"}
        for change in changes:
            if change["type"] != "google_org_policy_policy":
                continue
            policy = change["change"]["after"]
            parent = f"projects/{project['number']}"
            assert policy["parent"] == parent, "Ingress exception escaped the dedicated project"
            assert policy["name"] == f"{parent}/policies/run.allowedIngress", "Unrelated policy changed"
            spec = policy["spec"][0]
            assert not spec["inherit_from_parent"]
            assert len(spec["rules"]) == 1
            assert spec["rules"][0]["values"][0]["allowed_values"] == ["all"]
        print(f"PASS: {len(changes)} planned resources, zero load balancer/IP/Armor/proxy resources")


if __name__ == "__main__":
    main()
