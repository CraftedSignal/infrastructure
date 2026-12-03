#!/usr/bin/env python3
"""Reconcile three private runtime-security tickets from sanitized reports only."""
import argparse
import html
import json
import os
from pathlib import Path
import re
import stat
import sys
import urllib.error
import urllib.request

import runtime_security as security

REPOSITORY = "CraftedSignal/infrastructure"
TITLES = {"customer-images": "[Runtime security] Customer image HIGH/CRITICAL findings",
          "managed-gke": "[Runtime security] Google-distributed GKE image HIGH/CRITICAL findings",
          "coverage": "[Runtime security] Incomplete inventory or image scan coverage"}
BEGIN, END = "<!-- runtime-security:begin -->", "<!-- runtime-security:end -->"
MAX_BODY = 55000
EVIDENCE_URL = re.compile(r"https://github\.com/CraftedSignal/infrastructure/(?:actions/runs/[0-9]+(?:/attempts/[0-9]+)?|issues/[0-9]+)\Z")


def marker(category):
    return "<!-- cs-runtime-security:v1:" + category + " -->"


def safe(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("invalid report text")
    value = "".join(c for c in value if c.isprintable())
    return html.escape(value).replace("@", "&#64;").replace("`", "&#96;").replace("|", "&#124;")


def load(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > security.MAX_BYTES:
        raise ValueError("invalid report file")
    with path.open() as stream:
        return json.load(stream)


def google_distributed(image):
    return security.google_managed_gke_image(image)


def build_report(directory, run_url, evidence_label="GitHub Actions runtime scan"):
    if not EVIDENCE_URL.fullmatch(run_url):
        raise ValueError("invalid evidence URL")
    evidence = "Evidence: [" + safe(evidence_label) + "](" + run_url + ")."
    try:
        summary, inventory = load(directory / "summary.json"), load(directory / "inventory.json")
        images = inventory["images"]
        if not images or len(images) > security.MAX_IMAGES:
            raise ValueError("invalid inventory count")
        lookup = {}
        for image in images:
            key = (security.image_ref(image["image"]), image["platform"])
            if key[0] != image["image"] or key[1] not in {"linux/amd64", "linux/arm64"} or key in lookup or not image["uses"]:
                raise ValueError("invalid inventory identity")
            lookup[key] = image
        inventory_count = len(lookup)
        excluded_count = 0
        if "scan_targets" in inventory:
            scoped = inventory["scan_policy"] == "customer_and_deployed_third_party"
            targets, excluded = security.select_scan_images(images, {"exclude_google_managed_gke": scoped})
            if inventory["scan_policy"] not in {"all_runtime_images", "customer_and_deployed_third_party"} or inventory["scan_targets"] != targets or inventory["excluded_images"] != excluded:
                raise ValueError("invalid scan scope partition")
            excluded_count = len(excluded)
            lookup = {(i["image"], i["platform"]): i for i in targets}
            if summary["inventory_images"] != inventory_count or summary["excluded_image_count"] != excluded_count or summary["scan_policy"] != inventory["scan_policy"]:
                raise ValueError("inconsistent scan scope")
        if type(summary["complete"]) is not bool or type(summary["passed"]) is not bool:
            raise ValueError("invalid summary status")
        issues = summary["issues"]
        if not isinstance(issues, list) or len(issues) > 10000:
            raise ValueError("invalid coverage issues")
        groups = {"customer-images": [], "managed-gke": []}
        seen, high = set(), 0
        files = list(directory.glob("scan-*.json"))
        if len(files) > security.MAX_IMAGES:
            raise ValueError("too many scan reports")
        for path in files:
            report = load(path)
            key = (report["image"], report["platform"])
            if key not in lookup or key in seen or type(report["packages"]) is not int or report["packages"] <= 0:
                raise ValueError("unexpected image report")
            seen.add(key)
            actual = 0
            uses = lookup[key]["uses"]
            targets = sorted({safe(u["resource"]) + " / " + safe(u["container"]) for u in uses})
            category = "managed-gke" if google_distributed(lookup[key]) else "customer-images"
            for vulnerability in report["vulnerabilities"]:
                severity = vulnerability["severity"]
                if severity not in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    raise ValueError("invalid severity")
                if severity not in {"HIGH", "CRITICAL"}:
                    continue
                actual += 1
                groups[category].append((safe(vulnerability["id"]), safe(vulnerability["package"]),
                    safe(vulnerability["installed_version"]), safe(vulnerability["fixed_version"] or "No vendor fix listed"),
                    severity, safe(report["image"]).replace("&#64;", "@"), key[1], ", ".join(targets[:3]) + (" (+more uses)" if len(targets) > 3 else "")))
            if report["high_critical"] != actual:
                raise ValueError("inconsistent scan count")
            high += actual
        if summary["expected_images"] != len(lookup) or summary["scanned_images"] != len(seen) or summary["high_critical"] != high:
            raise ValueError("inconsistent summary counts")
        complete = not issues and seen == set(lookup)
        if summary["complete"] != complete or summary["passed"] != (complete and high == 0):
            raise ValueError("inconsistent summary status")
        desired = {}
        for category, rows in groups.items():
            if not rows:
                continue
            unique = sorted(set(rows))
            text = [evidence, "", f"{len(rows)} HIGH/CRITICAL package finding instances across {len({r[5] for r in rows})} image digests.",
                    f"Inventory: {inventory_count} image/platform pairs; {excluded_count} Google-managed GKE images outside the selected scan scope.",
                    "These are package findings, not confirmation of exploitability. Unfixed findings remain included."]
            previous_image = None
            for row in unique[:60]:
                if previous_image != row[5:7]:
                    text.extend(["", "Image: `" + row[5] + "` (`" + row[6] + "`). Uses: " + row[7] + ".", "",
                                 "| Advisory | Package | Installed | Fixed | Severity |",
                                 "|---|---|---|---|---|"])
                    previous_image = row[5:7]
                text.append("| " + " | ".join(row[:5]) + " |")
            if len(unique) > 60:
                text.append(f"Showing 60/{len(unique)} distinct finding records; consult this run's private sanitized reports for the full list.")
            text.extend(["", "Action: " + ("Evaluate GKE vendor fixes/backports and the managed rollout path; do not replace managed add-ons or suppress findings to clear this ticket."
                         if category == "managed-gke" else "Update/rebuild the owning image with the fixed dependency, scan its immutable artifact and deploy through the normal reviewed path."),
                         "", "Coverage: " + ("complete." if complete else "incomplete; missing results do not prove remediation."),
                         "This ticket is updated in place. It closes only after a complete scan has no remaining findings for this group. See #166 for the original remediation investigation."])
            desired[category] = "\n".join(text)[:MAX_BODY]
        if not complete:
            text = [evidence, "", f"Scanned {len(seen)}/{len(lookup)} image/platform pairs. This scan is incomplete and cannot establish a clean runtime.", ""]
            for issue in issues[:100]:
                # Explicit projection: never stringify arbitrary API/Trivy fields.
                code = safe(issue["code"])
                fields = [safe(issue[key]) for key in ("image", "platform", "scope", "resource", "expected", "actual") if key in issue]
                text.append("- `" + code + "`" + (": " + "; ".join(fields) if fields else ""))
            text.extend(["", "Restore read-only inventory/image access or scanner execution, then rerun. No missing image is counted as clean. Existing vulnerability tickets stay open until a complete scan confirms remediation."])
            desired["coverage"] = "\n".join(text)[:MAX_BODY]
        return desired, complete
    except (OSError, ValueError, KeyError, TypeError, security.Incomplete):
        # Missing artifacts (including setup/auth failure) must not close tickets.
        return {"coverage": evidence + "\n\nThe runtime report set is missing, invalid or inconsistent. Check the workflow/setup failure and rerun. No clean result or remediation can be inferred; existing finding tickets remain open."}, False


def issue_body(category, evidence):
    return marker(category) + "\n" + BEGIN + "\n" + evidence + "\n" + END + "\n\n## Maintainer notes\n"


def replace_evidence(body, evidence):
    if body.count(BEGIN) != 1 or body.count(END) != 1 or body.index(BEGIN) > body.index(END):
        raise ValueError("invalid managed issue block")
    start, end = body.index(BEGIN) + len(BEGIN), body.index(END)
    return body[:start] + "\n" + evidence + "\n" + body[end:]


def plan(existing, desired, complete):
    owned = {}
    for issue in existing:
        if "pull_request" in issue:
            continue
        for category in TITLES:
            if (issue.get("body") or "").startswith(marker(category) + "\n"):
                if category in owned:
                    raise ValueError("duplicate managed runtime tickets")
                owned[category] = issue
    actions = []
    for category, title in TITLES.items():
        previous = owned.get(category)
        if category in desired:
            body = replace_evidence(previous["body"], desired[category]) if previous else issue_body(category, desired[category])
            if not previous:
                actions.append({"create": True, "title": title, "body": body, "assignees": ["hazcod"]})
            elif previous.get("body") != body or previous["state"] != "open":
                actions.append({"number": previous["number"], "title": title, "body": body, "state": "open", "state_reason": "reopened"})
        elif complete and previous and previous["state"] == "open":
            body = replace_evidence(previous["body"], "A complete runtime scan found no remaining findings in this group within the selected scan scope. Out-of-scope Google-managed images are not asserted remediated. Latest evidence: " + desired.get("_evidence", "see the successful daily runtime scan."))
            actions.append({"number": previous["number"], "body": body, "state": "closed", "state_reason": "completed"})
    return actions


class GitHub:
    def __init__(self, token):
        if not token:
            raise ValueError("GitHub issue token is unavailable")
        self.token = token

    def request(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request("https://api.github.com/repos/" + REPOSITORY + path, data=data, method=method,
            headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                     "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28"})
        # No redirects to another host and no raw response/exception diagnostics.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *_args, **_kwargs):
                return None
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
                raw = response.read(security.MAX_BYTES + 1)
                if len(raw) > security.MAX_BYTES:
                    raise ValueError("oversized GitHub issue response")
                return json.loads(raw)
        except (OSError, ValueError):
            raise ValueError("GitHub issue API request failed") from None

    def issues(self):
        found = []
        for page in range(1, 21):
            batch = self.request("GET", f"/issues?state=all&per_page=100&page={page}&sort=created&direction=asc")
            if not isinstance(batch, list):
                raise ValueError("invalid GitHub issue listing")
            found.extend(batch)
            if len(batch) < 100:
                return found
        raise ValueError("GitHub issue pagination limit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--evidence-label", default="GitHub Actions runtime scan")
    parser.add_argument("--apply", action="store_true", help="write private infrastructure issues; default is a local preview")
    args = parser.parse_args()
    try:
        desired, complete = build_report(args.reports, args.run_url, args.evidence_label)
        if not args.apply:
            print(json.dumps({"complete": complete, "desired": desired}, indent=2))
            return 0
        # Refuse publication after a future visibility transition.
        client = GitHub(os.environ.get("GH_TOKEN"))
        if client.request("GET", "").get("private") is not True:
            raise ValueError("runtime issues require the private infrastructure repository")
        desired["_evidence"] = args.run_url
        actions = plan(client.issues(), desired, complete)
        numbers = []
        for action in actions:
            payload = dict(action)
            if payload.pop("create", False):
                response = client.request("POST", "/issues", payload)
            else:
                number = payload.pop("number")
                response = client.request("PATCH", "/issues/" + str(int(number)), payload)
            numbers.append(response["number"])
        print(json.dumps({"complete": complete, "issue_writes": len(numbers), "issues": numbers}))
        return 0
    except (ValueError, OSError, KeyError, TypeError):
        print("Runtime issue reconciliation failed; inspect private reports and configuration.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
