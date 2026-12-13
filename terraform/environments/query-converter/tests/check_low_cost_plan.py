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
    for plan in plans:
        changes = plan["resource_changes"]
        forbidden = [change["address"] for change in changes
                     if change["type"].startswith("google_compute_")
                     or change["type"].startswith("cloudflare_")]
        assert not forbidden, f"Unexpected paid edge/proxy resources: {forbidden}"
        print(f"PASS: {len(changes)} planned resources, zero load balancer/IP/Armor/proxy resources")


if __name__ == "__main__":
    main()
