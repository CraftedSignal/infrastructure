#!/usr/bin/env python3
"""Read-only runtime inventory and exact-artifact vulnerability checks.

Never persist raw API responses or raw Trivy image configuration. CLI stderr
is deliberately suppressed: auth helpers and images may contain private data.
"""

import argparse
import base64
import datetime as dt
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


MAX_BYTES = 16 * 1024 * 1024
MAX_PAGES = 20
MAX_ITEMS = 5000
MAX_IMAGES = 128
TOTAL_SECONDS = 1800
TRIVY_VERSION = "0.75.0"
# A merged pin runs only after the deploy that follows the merge: main CI, the
# deploy queue and the rollout took about 13 minutes on 2026-12-23.
ROLLOUT_GRACE_SECONDS = 1800
PIN_HISTORY = 20
# A deploy leaves a Cloud Run service reconciling for a minute or two. The
# public site is deployed after every publication: 3 of 19 scans up to
# 2026-12-23 met it mid-rollout and failed on that alone.
SETTLE_POLL_SECONDS = 10
SETTLE_WAIT_SECONDS = 300
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
REFERENCE = re.compile(r"([a-zA-Z0-9._:/-]+)@(sha256:[0-9a-f]{64})\Z")
RESOURCE = re.compile(r"projects/[a-z0-9-]+/locations/[a-z0-9-]+/(?:services|jobs)/[a-z0-9-]+(?:/(?:revisions|executions|tasks)/[a-z0-9-]+)*\Z")
SERVICE = re.compile(r"projects/[a-z0-9-]+/locations/[a-z0-9-]+/services/[a-z0-9-]+\Z")
PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
REPOSITORY = re.compile(r"[a-z0-9._/-]+\Z")
# Registries Google Cloud hosts inside a project: Artifact Registry in any
# location and the legacy Container Registry hosts.
PROJECT_REGISTRY = re.compile(r"(?:[a-z0-9-]+-docker\.pkg\.dev|(?:[a-z0-9-]+\.)?gcr\.io)/([^/]+)/")


class Incomplete(Exception):
    """Only fixed diagnostic codes belong in this exception."""


def image_ref(value):
    value = value.removeprefix("docker-pullable://")
    match = REFERENCE.fullmatch(value)
    if not match or ".." in match[1] or "//" in match[1]:
        raise Incomplete("unresolved_image_digest")
    repository, digest = match.groups()
    # A tag may precede @sha256; remove it without removing a registry port.
    head, separator, tail = repository.rpartition("/")
    tail = tail.split(":", 1)[0]
    repository = head + separator + tail
    first = repository.split("/", 1)[0]
    if "/" not in repository:
        repository = "docker.io/library/" + repository
    elif "." not in first and ":" not in first and first != "localhost":
        repository = "docker.io/" + repository
    return repository + "@" + digest


def platform_name(os_name, architecture):
    if os_name != "linux" or architecture not in {"amd64", "arm64"}:
        raise Incomplete("unsupported_runtime_platform")
    return os_name + "/" + architecture


def record(kind, resource, container, image, platform, management="customer-or-unclassified"):
    return {"kind": kind, "resource": resource, "container": container,
            "image": image_ref(image), "platform": platform, "management": management}


def node_platforms(nodes):
    return {n["metadata"]["name"]: n.get("status", {}).get("nodeInfo", {}) for n in nodes}


def gke_records(pods, nodes):
    platforms = node_platforms(nodes)
    records = []
    for pod in pods:
        records.extend(gke_pod_records(pod, platforms))
    if not records:
        raise Incomplete("empty_gke_runtime_inventory")
    return records


def gke_pod_records(pod, node_platforms):
    records = []
    status, spec, meta = pod.get("status", {}), pod.get("spec", {}), pod.get("metadata", {})
    if status.get("phase") in {"Succeeded", "Failed"}:
        return []
    info = node_platforms.get(spec.get("nodeName"))
    if not info:
        raise Incomplete("missing_pod_node_inventory")
    platform = platform_name(info.get("operatingSystem"), info.get("architecture"))
    management = "customer-or-unclassified"
    if (meta.get("namespace") in {"kube-system", "gke-managed-system", "gke-managed-cim"}
            and meta.get("labels", {}).get("addonmanager.kubernetes.io/mode") in {"Reconcile", "EnsureExists"}):
        # Attribution only. This never exempts an image from a scan/policy.
        management = "google-managed-addon"
    resource = "gke/" + meta["namespace"] + "/" + meta["name"]
    for spec_key, status_key in [("containers", "containerStatuses"),
                                 ("initContainers", "initContainerStatuses"),
                                 ("ephemeralContainers", "ephemeralContainerStatuses")]:
        observed = {s["name"]: s for s in status.get(status_key, [])}
        for container in spec.get(spec_key, []):
            state = observed.get(container["name"], {})
            # Completed init/ephemeral containers were used by this live
            # pod; include them too. Waiting/new containers are incomplete.
            if not ({"running", "terminated"} & state.get("state", {}).keys()):
                raise Incomplete("missing_container_runtime_state")
            actual = state.get("imageID", "")
            if actual.startswith("containerd://"):
                # A bare runtime ID is ambiguous (config vs manifest).
                # Accept only when it equals the explicit declared digest.
                declared = image_ref(container["image"])
                if actual != "containerd://" + declared.split("@", 1)[1]:
                    raise Incomplete("ambiguous_container_runtime_id")
                actual = declared
            records.append(record("pod_container", resource, container["name"], actual, platform, management))
    return records


def cloud_containers(kind, resource, containers):
    if not containers:
        raise Incomplete("missing_cloud_run_containers")
    # Cloud Run's documented runtime contract is linux/amd64, independent of
    # whether the scanner runner itself is ARM64.
    return [record(kind, resource, c.get("name", "container-" + str(i)), c["image"], "linux/amd64")
            for i, c in enumerate(containers)]


def checked_resource(name):
    if not RESOURCE.fullmatch(name):
        raise Incomplete("invalid_cloud_resource_name")
    return name


def settled(resource, get, waits, pause):
    """A resource Cloud Run is still rolling out, read again until it settles.

    `waits` is what is left of the scan's allowance, shared by every resource
    of the scan. A resource that is still reconciling when it runs out is
    returned as it is, and the inventory reports it.
    """
    while resource.get("reconciling") and next(waits, None) is not None:
        pause(SETTLE_POLL_SECONDS)
        name = checked_resource(resource["name"])
        resource = get(name)
        if resource.get("name") != name:
            raise Incomplete("unexpected_cloud_run_resource")
    return resource


def service_records(service, get_revision):
    name = checked_resource(service["name"])
    if service.get("reconciling"):
        raise Incomplete("cloud_run_reconciling")
    traffic = service.get("trafficStatuses", [])
    if not traffic or sum(t.get("percent", 0) for t in traffic) != 100:
        raise Incomplete("missing_cloud_run_traffic_inventory")
    records, seen = [], set()
    for target in traffic:
        if target.get("percent", 0) <= 0 and not target.get("tag"):
            continue
        revision = target.get("revision", "")
        revision = revision if "/" in revision else name + "/revisions/" + revision
        checked_resource(revision)
        if not revision.startswith(name + "/revisions/"):
            raise Incomplete("unexpected_cloud_run_revision")
        if revision in seen:
            continue
        seen.add(revision)
        detail = get_revision(revision)
        if detail.get("reconciling"):
            raise Incomplete("cloud_run_reconciling")
        records.extend(cloud_containers("serving_revision", revision, detail.get("containers")))
    return records


def job_records(job, list_executions, list_tasks):
    name = checked_resource(job["name"])
    if job.get("reconciling"):
        raise Incomplete("cloud_run_reconciling")
    records = cloud_containers("configured_job", name, job.get("template", {}).get("template", {}).get("containers"))
    for execution in list_executions(name):
        execution_name = checked_resource(execution["name"])
        if not execution_name.startswith(name + "/executions/"):
            raise Incomplete("unexpected_cloud_run_execution")
        if execution.get("completionTime"):
            continue
        if execution.get("reconciling"):
            raise Incomplete("cloud_run_reconciling")
        if not execution.get("runningCount", 0):
            continue
        running = 0
        for task in list_tasks(execution_name):
            if task.get("completionTime"):
                continue
            if task.get("reconciling"):
                raise Incomplete("cloud_run_reconciling")
            if not task.get("startTime"):
                continue
            task_name = checked_resource(task["name"])
            if not task_name.startswith(execution_name + "/tasks/"):
                raise Incomplete("unexpected_cloud_run_task")
            records.extend(cloud_containers("running_task", task_name, task.get("containers")))
            running += 1
        if running != execution["runningCount"]:
            raise Incomplete("cloud_run_running_task_inventory_changed")
    return records


def deduplicate(records):
    images = {}
    for item in records:
        key = (item["image"].split("@", 1)[1], item["platform"])
        image = images.setdefault(key, {"image": item["image"], "platform": item["platform"], "uses": []})
        image["uses"].append({k: v for k, v in item.items() if k not in {"image", "platform"}})
    if len(images) > MAX_IMAGES:
        raise Incomplete("runtime_image_limit")
    return list(images.values())


def google_managed_gke_image(image):
    """Conservative scope rule: known GKE distribution AND every use is system-managed.

    Namespace/labels alone never exclude a customer or arbitrary vendor image.
    A shared image used in an application namespace remains a scan target.
    """
    repository = image["image"].split("@", 1)[0]
    distribution = (repository.startswith("europe-west1-artifactregistry.gcr.io/gke-release/gke-release/") or
                    repository.startswith("europe-west1-artifactregistry.gcr.io/gke-release-staging/gke-release-staging/") or
                    repository.startswith("gke.gcr.io/"))
    namespaces = ("gke/kube-system/", "gke/gke-managed-system/", "gke/gke-managed-cim/", "gke/gke-gmp-system/")
    uses = image.get("uses", [])
    return bool(distribution and uses) and all(u.get("kind") == "pod_container" and
        u.get("resource", "").startswith(namespaces) for u in uses)


def select_scan_images(images, config):
    exclude = config.get("exclude_google_managed_gke", False)
    if type(exclude) is not bool:
        raise Incomplete("invalid_scan_scope_policy")
    targets, excluded = [], []
    for image in images:
        if exclude and google_managed_gke_image(image):
            excluded.append(dict(image, reason="google_managed_gke_outside_scan_scope"))
        else:
            targets.append(image)
    return targets, excluded


def registry_project(repository):
    match = PROJECT_REGISTRY.match(repository)
    return match[1] if match else None


def first_party_policy(config):
    """Which images are ours, and which of them a workflow releases without a Git pin.

    Every registry of a scanned project is first-party. A workflow release names
    the one Cloud Run service whose image a protected workflow of another
    repository deploys. Each release is a new digest, so Git holds no pin for
    it; the same image anywhere else still needs one.
    """
    invalid = Incomplete("invalid_first_party_policy")
    scopes, releases = config.get("cloud_run"), config.get("workflow_releases", [])
    if not isinstance(scopes, list) or not isinstance(releases, list) or not all(isinstance(item, dict) for item in scopes + releases):
        raise invalid
    projects = {scope.get("project") for scope in scopes}
    if not projects or not all(isinstance(project, str) and PROJECT.fullmatch(project) for project in projects):
        raise invalid
    pinned = {name for pin in config.get("pins", []) for name in (pin["repository"], *pin.get("repository_aliases", []))}
    services = {}
    for release in releases:
        if set(release) != {"repository", "service", "workflow"} or not all(isinstance(value, str) and value for value in release.values()):
            raise invalid
        repository, service = release["repository"], release["service"]
        if (not REPOSITORY.fullmatch(repository) or registry_project(repository) not in projects
                or not SERVICE.fullmatch(service) or repository in services or repository in pinned):
            raise invalid
        services[repository] = service
    return {"projects": frozenset(projects), "workflow_releases": services}


def pin_issues(records, pins, policy):
    issues, seen = [], set()
    for item in records:
        repository = item["image"].split("@", 1)[0]
        if repository in pins:
            seen.add(repository)
            pin = pins[repository]
            if item["image"] not in (pin["image"], pin.get("rolling_out_from")):
                issues.append({"code": "git_pin_drift", "resource": item["resource"], "expected": pin["image"], "actual": item["image"]})
        elif registry_project(repository) in policy["projects"]:
            service = policy["workflow_releases"].get(repository)
            if service is None or not item["resource"].startswith(service + "/revisions/"):
                issues.append({"code": "first_party_git_pin_missing", "resource": item["resource"], "actual": item["image"]})
    for repository, pin in pins.items():
        if pin.get("required") and repository not in seen:
            issues.append({"code": "required_artifact_missing", "expected": pin["image"]})
    return issues


def pin_image(pin, contents):
    """The one image a pin names, read from the text of its source."""
    # One explicitly reviewed old repository may coexist in configuration
    # during a rename, but only the single committed image is required.
    aliases = pin.get("repository_aliases", [])
    if (not isinstance(aliases, list) or len(aliases) > 1
            or any(not isinstance(alias, str) or alias == pin["repository"] for alias in aliases)
            or aliases and (pin.get("digest_marker") or pin.get("json_key"))):
        raise Incomplete("invalid_git_pin_aliases")
    repositories = [pin["repository"], *aliases]
    if pin.get("json_key"):
        image = image_ref(json.loads(contents)[pin["json_key"]])
    else:
        images = set()
        for repository in repositories:
            marker = pin.get("digest_marker", repository + "@sha256:")
            matches = re.findall(re.escape(marker) + r"([0-9a-f]{64})(?![0-9a-f])", contents)
            images.update(image_ref(repository + "@sha256:" + value) for value in matches)
        if len(images) != 1:
            raise Incomplete("missing_or_ambiguous_git_pin")
        image = images.pop()
    if image.split("@", 1)[0] not in repositories:
        raise Incomplete("git_pin_repository_mismatch")
    return image


def replaced_image(root, pin, image, now, command):
    """The image this pin replaced within the rollout grace, or None.

    Until the deploy that follows a pin merge has finished, the workload still
    runs the image the pin named before, which was reviewed as well. The grace
    starts at the commit that changed the pin. History that cannot name the
    replaced image gives no grace.
    """
    git = ["git", "-C", str(root)]
    try:
        log = command(git + ["log", "-n", str(PIN_HISTORY), "--format=%H %ct", "--", pin["source"]]).decode().split()
        changed = None
        for commit, committed in zip(log[::2], log[1::2]):
            earlier = pin_image(pin, command(git + ["show", commit + ":" + pin["source"]]).decode())
            if earlier != image:
                return earlier if changed is not None and 0 <= now - changed < ROLLOUT_GRACE_SECONDS else None
            changed = int(committed)
    except (Incomplete, KeyError, TypeError, ValueError):
        pass
    return None


def load_pins(root, config, now=None, command=None):
    """Reviewed pins of the working tree; `now` is the scan time.

    With a scan time, a pin that changed within the rollout grace also names
    the image it replaced.
    """
    pins = {}
    for pin in config["pins"]:
        image = pin_image(pin, (root / pin["source"]).read_text())
        repository = image.split("@", 1)[0]
        if repository in pins:
            raise Incomplete("duplicate_git_pin_repository")
        pins[repository] = {"image": image, "required": pin.get("required", False)}
        replaced = None if now is None else replaced_image(root, pin, image, now, command or run_command)
        if replaced:
            pins[repository]["rolling_out_from"] = replaced
    return pins


def run_command(args, timeout=30, env=None):
    """No shell, bounded output/deadline, no command/error-body disclosure."""
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=env, start_new_session=True)
    output = bytearray()
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Incomplete("command_timeout")
            for key, _ in selector.select(min(remaining, 1)):
                data = os.read(key.fd, 65536)
                if not data:
                    selector.unregister(key.fileobj)
                output.extend(data)
                if len(output) > MAX_BYTES:
                    raise Incomplete("command_output_limit")
        if process.wait(timeout=max(0.1, deadline-time.monotonic())) != 0:
            raise Incomplete("command_failed")
        return bytes(output)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise Incomplete("command_failed") from exc
    finally:
        # The leader may already have exited while descendants still hold its
        # stdout or credentials. This invocation owns the whole new session.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            process.wait()
            process.stdout.close()
            selector.close()


def terminate(signum, _frame):
    # Unwind finally blocks, including process-group and credential cleanup.
    # A second termination signal must not interrupt that cleanup.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise SystemExit(128 + signum)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise Incomplete("unexpected_api_redirect")


class ReadOnlyClient:
    def __init__(self, token, command=run_command):
        self.token, self.command = token, command
        self.deadline = time.monotonic() + 600

    def get(self, path):
        return self._get("https://run.googleapis.com/v2/" + path, "cloud_run_api_failed")

    def cloud_run_state(self, project):
        if not re.fullmatch(r"[a-z0-9-]+", project):
            raise Incomplete("invalid_cloud_run_project")
        result = self._get("https://serviceusage.googleapis.com/v1/projects/" + project
                           + "/services/run.googleapis.com?fields=name,state", "service_usage_api_failed")
        # Service Usage canonicalizes a project ID to its numeric project name.
        if (not isinstance(result.get("state"), str) or result["state"] not in {"ENABLED", "DISABLED"}
                or not isinstance(result.get("name"), str)
                or not re.fullmatch(r"projects/[a-z0-9-]+/services/run\.googleapis\.com", result["name"])):
            raise Incomplete("invalid_cloud_run_api_state")
        return {"state": result["state"], "service": result["name"],
                "checked_at": dt.datetime.now(dt.timezone.utc).isoformat()}

    def _get(self, url, failure_code):
        if time.monotonic() >= self.deadline:
            raise Incomplete("inventory_timeout")
        request = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token})
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
                data = response.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise Incomplete("api_response_limit")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise Incomplete("invalid_api_response")
            return result
        except (urllib.error.URLError, ValueError) as exc:
            raise Incomplete(failure_code) from exc

    def list(self, path, key):
        items, token, seen = [], "", set()
        for _ in range(MAX_PAGES):
            query = urllib.parse.urlencode({"pageSize": 500, "pageToken": token})
            page = self.get(path + "?" + query)
            values = page.get(key, [])
            if not isinstance(values, list):
                raise Incomplete("invalid_api_list")
            items.extend(values)
            if len(items) > MAX_ITEMS:
                raise Incomplete("inventory_item_limit")
            token = page.get("nextPageToken", "")
            if not token:
                return items
            if token in seen:
                raise Incomplete("repeated_api_page_token")
            seen.add(token)
        raise Incomplete("inventory_page_limit")

    def kube_list(self, kind):
        items, token, seen = [], "", set()
        for _ in range(MAX_PAGES):
            if time.monotonic() >= self.deadline:
                raise Incomplete("inventory_timeout")
            query = urllib.parse.urlencode({"limit": 500, "continue": token})
            data = self.command(["kubectl", "--request-timeout=30s", "get", "--raw", "/api/v1/" + kind + "?" + query], 40)
            page = json.loads(data)
            if not isinstance(page.get("items"), list):
                raise Incomplete("invalid_kubernetes_list")
            items.extend(page["items"])
            if len(items) > MAX_ITEMS:
                raise Incomplete("inventory_item_limit")
            token = page.get("metadata", {}).get("continue", "")
            if not token:
                return items
            if token in seen:
                raise Incomplete("repeated_api_page_token")
            seen.add(token)
        raise Incomplete("inventory_page_limit")


def collect(client, config, pause=time.sleep):
    records, issues, scopes = [], [], []
    waits = iter(range(SETTLE_WAIT_SECONDS // SETTLE_POLL_SECONDS))

    def settle(resource):
        return settled(resource, client.get, waits, pause)

    try:
        pods, platforms = client.kube_list("pods"), node_platforms(client.kube_list("nodes"))
        for pod in pods:
            try:
                records.extend(gke_pod_records(pod, platforms))
            except (Incomplete, KeyError, TypeError, ValueError) as exc:
                issues.append({"code": str(exc) if isinstance(exc, Incomplete) else "invalid_gke_pod", "scope": "gke"})
        if not records:
            raise Incomplete("empty_gke_runtime_inventory")
    except (Incomplete, KeyError, TypeError, ValueError) as exc:
        issues.append({"code": str(exc) if isinstance(exc, Incomplete) else "invalid_gke_inventory", "scope": "gke"})
    for scope in config["cloud_run"]:
        parent = "projects/" + scope["project"] + "/locations/" + scope["region"]
        evidence = {"project": scope["project"], "region": scope["region"],
                    "api_state": "UNKNOWN", "applicability": "incomplete"}
        scopes.append(evidence)
        try:
            state = client.cloud_run_state(scope["project"])
            if state["state"] not in {"ENABLED", "DISABLED"}:
                raise Incomplete("invalid_cloud_run_api_state")
            evidence.update(api_state=state["state"], service=state["service"], checked_at=state["checked_at"],
                            applicability="not_applicable" if state["state"] == "DISABLED" else "applicable")
        except (Incomplete, KeyError, TypeError, ValueError) as exc:
            issues.append({"code": str(exc) if isinstance(exc, Incomplete) else "invalid_cloud_run_api_state", "scope": parent})
            continue
        if state["state"] == "DISABLED":
            # Cloud Run resources are deleted when its API is disabled. Record
            # fresh authoritative evidence rather than inventing an empty list
            # from an ambiguous Run API permission/availability error.
            continue
        for kind in ["services", "jobs"]:
            try:
                resources = client.list(parent + "/" + kind, kind)
            except (Incomplete, KeyError, TypeError, ValueError) as exc:
                issues.append({"code": str(exc) if isinstance(exc, Incomplete) else "invalid_cloud_run_inventory", "scope": parent + "/" + kind})
                continue
            for resource in resources:
                try:
                    if not resource["name"].startswith(parent + "/" + kind + "/"):
                        raise Incomplete("unexpected_cloud_run_scope")
                    if kind == "services":
                        records.extend(service_records(settle(resource), lambda name: settle(client.get(name))))
                    else:
                        records.extend(job_records(resource,
                            lambda name: client.list(name + "/executions", "executions"),
                            lambda name: client.list(name + "/tasks", "tasks")))
                except (Incomplete, KeyError, TypeError, ValueError) as exc:
                    issues.append({"code": str(exc) if isinstance(exc, Incomplete) else "invalid_cloud_run_resource", "scope": parent + "/" + kind})
    return records, issues, scopes


def sanitize_report(raw, image, platform):
    metadata = raw.get("Metadata", {})
    config = metadata.get("ImageConfig", {})
    if (raw.get("SchemaVersion") != 2 or raw.get("ArtifactType") != "container_image"
            or platform_name(config.get("os"), config.get("architecture")) != platform):
        raise Incomplete("scan_platform_or_schema_mismatch")
    expected_digest = image.split("@", 1)[1]
    if not any(value.endswith("@" + expected_digest) for value in metadata.get("RepoDigests", [])):
        raise Incomplete("scan_digest_mismatch")
    results = raw.get("Results")
    if not isinstance(results, list) or not results:
        raise Incomplete("scan_has_no_results")
    packages, vulnerabilities = 0, []
    for result in results:
        packages += len(result.get("Packages", []))
        for vulnerability in result.get("Vulnerabilities", []):
            severity = vulnerability.get("Severity")
            if severity not in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                raise Incomplete("invalid_vulnerability_severity")
            vulnerabilities.append({"id": vulnerability["VulnerabilityID"], "package": vulnerability["PkgName"],
                                    "installed_version": vulnerability.get("InstalledVersion", ""),
                                    "fixed_version": vulnerability.get("FixedVersion", ""), "severity": severity})
    if packages == 0:
        raise Incomplete("scan_has_no_detectable_packages")
    return {"image": image, "platform": platform, "packages": packages, "vulnerabilities": vulnerabilities,
            "high_critical": sum(v["severity"] in {"HIGH", "CRITICAL"} for v in vulnerabilities)}


def write_json(path, value):
    with path.open("w", encoding="utf-8") as stream:
        os.chmod(path, 0o600)
        json.dump(value, stream, indent=2)
        stream.write("\n")


def verify_database(path, now):
    metadata = json.loads(path.read_text())
    # Go's JSON time has up to nine fractional digits. Python 3.9/3.10 only
    # accepts three or six; retain microsecond precision without rounding a
    # future/stale timestamp into a different second or relaxing the age check.
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})", metadata["UpdatedAt"])
    if not match:
        raise Incomplete("stale_or_invalid_vulnerability_database")
    fraction = "." + match[2][:6].ljust(6, "0") if match[2] else ""
    updated = dt.datetime.fromisoformat(match[1] + fraction + match[3].replace("Z", "+00:00"))
    age = (now - updated).total_seconds()
    if metadata.get("Version") != 2 or age < -300 or age > 86400:
        raise Incomplete("stale_or_invalid_vulnerability_database")
    return {"updated_at": metadata["UpdatedAt"], "schema_version": metadata["Version"]}


def scan_images(images, output, token, scratch, command=run_command):
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("TRIVY_")}
    version = command(["trivy", "--version"], 30, clean_env).decode()
    if not re.search(r"^Version: " + re.escape(TRIVY_VERSION) + r"$", version, re.MULTILINE):
        raise Incomplete("unexpected_trivy_version")
    cache, docker = scratch / "cache", scratch / "docker"
    cache.mkdir(); docker.mkdir()
    auth = base64.b64encode(("oauth2accesstoken:" + token).encode()).decode()
    write_json(docker / "config.json", {"auths": {"europe-west1-docker.pkg.dev": {"auth": auth}}})
    empty_ignore, empty_config = scratch / "empty.ignore", scratch / "trivy.yaml"
    empty_ignore.touch(); empty_config.write_text("{}\n")
    env = clean_env
    env.update(DOCKER_CONFIG=str(docker), TRIVY_CACHE_DIR=str(cache))
    prefix = ["trivy", "--config", str(empty_config), "--cache-dir", str(cache)]
    command(prefix + ["image", "--download-db-only", "--no-progress", "--timeout", "4m"], 260, env)
    database = verify_database(cache / "db" / "metadata.json", dt.datetime.now(dt.timezone.utc))
    reports, issues = [], []
    deadline = time.monotonic() + TOTAL_SECONDS
    for index, image in enumerate(images):
        raw_path = scratch / ("raw-" + str(index) + ".json")
        try:
            remaining = min(260, deadline - time.monotonic())
            if remaining <= 0:
                raise Incomplete("scan_total_timeout")
            command(prefix + ["image", "--image-src", "remote", "--platform", image["platform"],
                "--scanners", "vuln", "--pkg-types", "os,library", "--list-all-pkgs",
                "--ignore-unfixed=false", "--ignorefile", str(empty_ignore), "--skip-db-update",
                "--format", "json", "--output", str(raw_path), "--exit-code", "0", "--no-progress",
                "--timeout", "4m", image["image"]], remaining, env)
            if not raw_path.is_file() or raw_path.stat().st_size > MAX_BYTES:
                raise Incomplete("missing_or_oversized_scan_report")
            report = sanitize_report(json.loads(raw_path.read_text()), image["image"], image["platform"])
            reports.append(report)
            write_json(output / ("scan-" + str(index) + ".json"), report)
        except (Incomplete, KeyError, TypeError, ValueError, OSError) as exc:
            issues.append({"code": str(exc) if isinstance(exc, Incomplete) else "invalid_scan_report", "image": image["image"], "platform": image["platform"]})
        finally:
            raw_path.unlink(missing_ok=True)
    return reports, issues, database


def finish_summary(images, reports, issues, database, excluded=None, scoped=False):
    excluded = excluded or []
    high = sum(report["high_critical"] for report in reports)
    complete = not issues and bool(images) and len(reports) == len(images)
    return {"issues": issues, "scanned_images": len(reports), "expected_images": len(images),
            "inventory_images": len(images) + len(excluded), "excluded_image_count": len(excluded),
            "scan_policy": "customer_and_deployed_third_party" if scoped else "all_runtime_images",
            "high_critical": high, "database": database, "complete": complete,
            "passed": complete and high == 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, help="new private scratch directory; workflow also removes it on cancellation")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    created_scratch = False
    summary = {"complete": False, "passed": False, "issues": [], "scanned_images": 0}
    scopes = []
    previous_sigterm = signal.signal(signal.SIGTERM, terminate)
    try:
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        pins = load_pins(args.root, config, time.time())
        policy = first_party_policy(config)
        token = run_command(["gcloud", "auth", "print-access-token", "--quiet"]).decode().strip()
        if not token or len(token) > 16384:
            raise Incomplete("missing_scanner_access_token")
        records, issues, scopes = collect(ReadOnlyClient(token), config)
        issues.extend(pin_issues(records, pins, policy))
        images = deduplicate(records)
        targets, excluded = select_scan_images(images, config)
        scoped = config.get("exclude_google_managed_gke", False)
        write_json(args.output / "inventory.json", {"records": records, "images": images, "scan_targets": targets,
            "excluded_images": excluded, "scan_policy": "customer_and_deployed_third_party" if scoped else "all_runtime_images",
            "issues": issues, "cloud_run_scopes": scopes})
        if args.scratch:
            args.scratch.mkdir(mode=0o700, parents=True, exist_ok=False)
            created_scratch = True
        with tempfile.TemporaryDirectory(prefix="runtime-security-", dir=args.scratch) as temporary:
            os.chmod(temporary, 0o700)
            reports, scan_issues, database = scan_images(targets, args.output, token, Path(temporary))
        issues.extend(scan_issues)
        summary = finish_summary(targets, reports, issues, database, excluded=excluded, scoped=scoped)
    except (Incomplete, KeyError, TypeError, ValueError, OSError) as exc:
        summary["issues"].append({"code": str(exc) if isinstance(exc, Incomplete) else "runtime_security_failed"})
    except SystemExit:
        summary.update(complete=False, passed=False)
        summary["issues"].append({"code": "scanner_terminated"})
        raise
    finally:
        summary["cloud_run_scopes"] = scopes
        try:
            write_json(args.output / "summary.json", summary)
        finally:
            if created_scratch:
                # Only remove the empty parent we created; never follow symlinks
                # or recursively delete a pre-existing operator path.
                try:
                    args.scratch.rmdir()
                except OSError:
                    pass
            signal.signal(signal.SIGTERM, previous_sigterm)
    print("Runtime security scan passed." if summary["passed"] else "Runtime security scan did not pass.")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
