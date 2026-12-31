import contextlib
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import urllib.error

import runtime_security as security


DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
APP = "europe-west1-docker.pkg.dev/example/shared/app"
IMAGE = APP + "@" + DIGEST
REGION = "projects/example/locations/europe-west1"
CONFIG = json.loads((Path(__file__).parent / "config.json").read_text())
POLICY = security.first_party_policy(CONFIG)


def pod():
    return {
        "metadata": {"name": "app-abc", "namespace": "production", "labels": {}},
        "spec": {"nodeName": "node-a", "containers": [{"name": "app", "image": APP + ":current"}]},
        "status": {"phase": "Running", "containerStatuses": [
            {"name": "app", "imageID": "docker-pullable://" + IMAGE, "state": {"running": {}}}
        ]},
    }


def node():
    return {"metadata": {"name": "node-a"}, "status": {"nodeInfo": {"operatingSystem": "linux", "architecture": "amd64"}}}


class RolloutGraceTests(unittest.TestCase):
    """A merged pin runs only after the deploy that follows the merge."""

    REPOSITORY = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/app"
    MERGED = 1_800_000_000
    PREVIOUS, CURRENT, FOREIGN = ("sha256:" + letter * 64 for letter in "abc")

    def git(self, root, *args, when=None):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                   GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.com",
                   GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.com")
        if when is not None:
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = "@%d +0000" % when
        subprocess.run(["git", "-C", str(root), *args], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def history(self, directory, write, pin, edits):
        """Commit each (seconds after the merge, digest, note) as one revision of the pin source."""
        root = Path(directory) / "repository"
        root.mkdir()
        self.git(root, "init", "--quiet", "--initial-branch=main")
        for offset, digest, note in edits:
            (root / pin["source"]).write_text(write(self.REPOSITORY + "@" + digest, note))
            self.git(root, "add", pin["source"])
            self.git(root, "commit", "--quiet", "-m", note, when=self.MERGED + offset)
        return root

    def manifest(self, edits):
        pin = {"repository": self.REPOSITORY, "source": "deployment.yaml", "required": True}
        return pin, lambda image, note: "# " + note + "\nimage: " + image + "\n", edits

    def record(self, edits):
        pin = {"repository": self.REPOSITORY, "source": "release.json", "json_key": "image", "required": True}
        return pin, lambda image, note: json.dumps({"image": image, "note": note}), edits

    def codes(self, pins, digest):
        running = {"image": self.REPOSITORY + "@" + digest, "resource": "gke/production/app"}
        return [issue["code"] for issue in security.pin_issues([running], pins, POLICY)]

    def test_previous_pin_passes_only_while_its_replacement_rolls_out(self):
        released = [(-86400, self.PREVIOUS, "old release"), (0, self.CURRENT, "new release")]
        for kind in (self.manifest, self.record):
            pin, write, edits = kind(released)
            with self.subTest(kind=kind.__name__), tempfile.TemporaryDirectory() as directory:
                root = self.history(directory, write, pin, edits)
                config = {"pins": [pin]}
                rolling = security.load_pins(root, config, now=self.MERGED + 300)
                self.assertEqual(rolling[self.REPOSITORY], {
                    "image": self.REPOSITORY + "@" + self.CURRENT, "required": True,
                    "rolling_out_from": self.REPOSITORY + "@" + self.PREVIOUS})
                self.assertEqual(self.codes(rolling, self.PREVIOUS), [])
                self.assertEqual(self.codes(rolling, self.CURRENT), [])
                self.assertEqual(self.codes(rolling, self.FOREIGN), ["git_pin_drift"])
                # A rollout that has not finished within the grace is a real drift.
                for now in (self.MERGED + security.ROLLOUT_GRACE_SECONDS, self.MERGED + 86400):
                    late = security.load_pins(root, config, now=now)
                    self.assertEqual(late[self.REPOSITORY], {"image": self.REPOSITORY + "@" + self.CURRENT, "required": True})
                    self.assertEqual(self.codes(late, self.PREVIOUS), ["git_pin_drift"])
                # A commit dated after the scan gives no grace.
                self.assertEqual(self.codes(security.load_pins(root, config, now=self.MERGED - 60), self.PREVIOUS), ["git_pin_drift"])
                # Without a scan time the pins come from the working tree alone.
                self.assertEqual(security.load_pins(root, config)[self.REPOSITORY],
                                 {"image": self.REPOSITORY + "@" + self.CURRENT, "required": True})

    def test_grace_starts_when_the_pin_changed_not_when_its_file_was_last_edited(self):
        pin, write, edits = self.manifest([(-86400, self.PREVIOUS, "old release"), (0, self.CURRENT, "new release"),
                                           (1500, self.CURRENT, "comment only")])
        with tempfile.TemporaryDirectory() as directory:
            root = self.history(directory, write, pin, edits)
            self.assertEqual(self.codes(security.load_pins(root, {"pins": [pin]}, now=self.MERGED + 1700), self.PREVIOUS), [])
            self.assertEqual(self.codes(security.load_pins(root, {"pins": [pin]}, now=self.MERGED + 1900), self.PREVIOUS),
                             ["git_pin_drift"], "an unrelated edit of the file must not restart the grace")

    def test_only_the_image_the_pin_replaced_is_accepted(self):
        pin, write, edits = self.manifest([(-172800, self.FOREIGN, "older release"), (-86400, self.PREVIOUS, "old release"),
                                           (0, self.CURRENT, "new release")])
        with tempfile.TemporaryDirectory() as directory:
            root = self.history(directory, write, pin, edits)
            pins = security.load_pins(root, {"pins": [pin]}, now=self.MERGED + 300)
            self.assertEqual(self.codes(pins, self.PREVIOUS), [])
            self.assertEqual(self.codes(pins, self.FOREIGN), ["git_pin_drift"])

    def test_unknown_history_gives_no_grace(self):
        pin, write, edits = self.manifest([(-86400, self.PREVIOUS, "old release"), (0, self.CURRENT, "new release")])
        with tempfile.TemporaryDirectory() as directory:
            root = self.history(directory, write, pin, edits)
            config, now = {"pins": [pin]}, self.MERGED + 300
            scenarios = {}
            # The checkout holds one commit: the replaced image is not known.
            shallow = Path(directory) / "shallow"
            self.git(Path(directory), "clone", "--quiet", "--depth", "1", root.as_uri(), str(shallow))
            scenarios["shallow checkout"] = shallow
            # Two commits are enough to know it.
            enough = Path(directory) / "enough"
            self.git(Path(directory), "clone", "--quiet", "--depth", "2", root.as_uri(), str(enough))
            self.assertEqual(self.codes(security.load_pins(enough, config, now=now), self.PREVIOUS), [])
            # Not a checkout at all.
            plain = Path(directory) / "plain"
            plain.mkdir()
            (plain / pin["source"]).write_text((root / pin["source"]).read_text())
            scenarios["no repository"] = plain
            # The working tree differs from the commit: its pin was never reviewed in Git.
            dirty = Path(directory) / "dirty"
            self.git(Path(directory), "clone", "--quiet", root.as_uri(), str(dirty))
            (dirty / pin["source"]).write_text(write(self.REPOSITORY + "@" + self.FOREIGN, "local edit"))
            for name, checkout in scenarios.items():
                with self.subTest(name=name):
                    pins = security.load_pins(checkout, config, now=now)
                    self.assertNotIn("rolling_out_from", pins[self.REPOSITORY])
                    self.assertEqual(self.codes(pins, self.PREVIOUS), ["git_pin_drift"])
            edited = security.load_pins(dirty, config, now=now)
            self.assertEqual(edited[self.REPOSITORY], {"image": self.REPOSITORY + "@" + self.FOREIGN, "required": True})
            self.assertEqual(self.codes(edited, self.CURRENT), ["git_pin_drift"])

    def test_an_unreadable_earlier_revision_gives_no_grace(self):
        pin, write, edits = self.manifest([(0, self.CURRENT, "new release")])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repository"
            root.mkdir()
            self.git(root, "init", "--quiet", "--initial-branch=main")
            (root / pin["source"]).write_text("# no image yet\n")
            self.git(root, "add", pin["source"])
            self.git(root, "commit", "--quiet", "-m", "placeholder", when=self.MERGED - 86400)
            (root / pin["source"]).write_text(write(self.REPOSITORY + "@" + self.CURRENT, "first release"))
            self.git(root, "commit", "--quiet", "-am", "first release", when=self.MERGED)
            pins = security.load_pins(root, {"pins": [pin]}, now=self.MERGED + 300)
            self.assertEqual(pins[self.REPOSITORY], {"image": self.REPOSITORY + "@" + self.CURRENT, "required": True})


class InventoryTests(unittest.TestCase):
    def test_database_accepts_go_nanosecond_timestamps_on_supported_local_python(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metadata.json"
            path.write_text(json.dumps({"Version": 2, "UpdatedAt": "2026-11-14T13:05:54.014761714Z"}))
            result = security.verify_database(path, dt.datetime(2026, 11, 14, 21, tzinfo=dt.timezone.utc))
            self.assertEqual(result["schema_version"], 2)

    def test_scope_skips_only_google_gke_images_used_exclusively_in_system_namespaces(self):
        managed = {"image": "europe-west1-artifactregistry.gcr.io/gke-release/gke-release/example@" + DIGEST,
                   "platform": "linux/amd64", "uses": [{"kind": "pod_container", "resource": "gke/kube-system/example", "container": "example"}]}
        customer = {"image": IMAGE, "platform": "linux/amd64", "uses": [{"kind": "pod_container", "resource": "gke/production/app"}]}
        temporal = {"image": "docker.io/temporalio/server@" + OTHER, "platform": "linux/amd64", "uses": [{"kind": "pod_container", "resource": "gke/temporal-system/server"}]}
        selected, excluded = security.select_scan_images([managed, customer, temporal], {"exclude_google_managed_gke": True})
        self.assertEqual(selected, [customer, temporal])
        self.assertEqual(excluded[0]["image"], managed["image"])
        self.assertEqual(excluded[0]["reason"], "google_managed_gke_outside_scan_scope")
        self.assertEqual(len(managed["uses"]), 1)

    def test_google_image_used_by_customer_and_unrecognized_system_images_stay_in_scan(self):
        mixed = {"image": "gke.gcr.io/example@" + DIGEST, "platform": "linux/amd64",
                 "uses": [{"kind": "pod_container", "resource": "gke/kube-system/example"}, {"kind": "pod_container", "resource": "gke/production/example"}]}
        unknown = {"image": IMAGE, "platform": "linux/amd64", "uses": [{"kind": "pod_container", "resource": "gke/kube-system/custom", "management": "google-managed-addon"}]}
        self.assertEqual(security.select_scan_images([mixed, unknown], {"exclude_google_managed_gke": True}), ([mixed, unknown], []))

    def test_scope_summary_keeps_excluded_inventory_distinct_from_scanned_coverage(self):
        image = {"image": IMAGE, "platform": "linux/amd64"}
        result = security.finish_summary([image], [{"high_critical": 0}], [], {}, excluded=[image], scoped=True)
        self.assertTrue(result["complete"])
        self.assertEqual(result["expected_images"], 1)
        self.assertEqual(result["inventory_images"], 2)
        self.assertEqual(result["excluded_image_count"], 1)
        self.assertEqual(result["scan_policy"], "customer_and_deployed_third_party")

    def test_observed_digest_and_node_architecture_override_tag_and_runner(self):
        records = security.gke_records([pod()], [node()])
        self.assertEqual([(r["image"], r["platform"]) for r in records], [(IMAGE, "linux/amd64")])
        self.assertNotIn("spec", records[0])

    def test_running_sidecars_init_and_ephemeral_images_are_included(self):
        value = pod()
        for spec_key, status_key in [("initContainers", "initContainerStatuses"), ("ephemeralContainers", "ephemeralContainerStatuses")]:
            value["spec"][spec_key] = [{"name": spec_key, "image": IMAGE}]
            value["status"][status_key] = [{"name": spec_key, "imageID": IMAGE, "state": {"running": {}}}]
        self.assertEqual(len(security.gke_records([value], [node()])), 3)

    def test_missing_or_ambiguous_runtime_digest_fails_closed(self):
        for image_id in ["", "containerd://" + OTHER]:
            value = pod()
            value["status"]["containerStatuses"][0]["imageID"] = image_id
            with self.assertRaises(security.Incomplete):
                security.gke_records([value], [node()])
        value = pod()
        value["spec"]["containers"][0]["image"] = IMAGE
        value["status"]["containerStatuses"][0]["imageID"] = "containerd://" + DIGEST
        self.assertEqual(security.gke_records([value], [node()])[0]["image"], IMAGE)

    def test_pending_container_and_missing_node_are_not_a_clean_inventory(self):
        value = pod()
        value["status"]["containerStatuses"] = []
        with self.assertRaises(security.Incomplete):
            security.gke_records([value], [node()])
        with self.assertRaises(security.Incomplete):
            security.gke_records([pod()], [])

    def test_managed_addons_are_classified_but_still_returned_for_scan(self):
        value = pod()
        value["metadata"].update(namespace="kube-system", labels={"addonmanager.kubernetes.io/mode": "Reconcile"})
        records = security.gke_records([value], [node()])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["management"], "google-managed-addon")
        self.assertEqual(security.gke_records([pod()], [node()])[0]["management"], "customer-or-unclassified")

    def test_cloud_run_includes_split_traffic_and_tagged_zero_percent_revision(self):
        service = {"name": REGION + "/services/api", "trafficStatuses": [
            {"revision": "api-one", "percent": 100}, {"revision": "api-two", "percent": 0, "tag": "canary"}
        ]}
        calls = []
        def get_revision(name):
            calls.append(name)
            return {"containers": [{"name": "web", "image": IMAGE}, {"name": "sidecar", "image": APP + "@" + OTHER}]}
        records = security.service_records(service, get_revision)
        self.assertEqual(len(records), 4)
        self.assertTrue(all(r["kind"] == "serving_revision" for r in records))
        self.assertEqual(len(calls), 2)
        service["reconciling"] = True
        with self.assertRaises(security.Incomplete):
            security.service_records(service, get_revision)

    def test_cloud_run_mutable_revision_image_is_not_resolved_from_current_tag(self):
        service = {"name": REGION + "/services/api", "trafficStatuses": [{"revision": "api-one", "percent": 100}]}
        with self.assertRaises(security.Incomplete):
            security.service_records(service, lambda _: {"containers": [{"image": APP + ":current"}]})

    def test_idle_job_is_labelled_configured_and_running_tasks_are_separate(self):
        job = {"name": REGION + "/jobs/batch", "template": {"template": {"containers": [{"image": IMAGE}]}}}
        execution = {"name": job["name"] + "/executions/one", "runningCount": 1}
        task = {"name": execution["name"] + "/tasks/one", "startTime": "2026-11-14T00:00:00Z", "containers": [{"image": APP + "@" + OTHER}]}
        records = security.job_records(job, lambda _: [execution], lambda _: [task])
        self.assertEqual([r["kind"] for r in records], ["configured_job", "running_task"])
        idle = security.job_records(job, lambda _: [], lambda _: self.fail("idle job has no tasks"))
        self.assertEqual([r["kind"] for r in idle], ["configured_job"])
        with self.assertRaises(security.Incomplete):
            security.job_records(job, lambda _: [execution], lambda _: [])

    def test_unfinished_reconciling_executions_and_tasks_fail_coverage(self):
        job = {"name": REGION + "/jobs/batch", "template": {"template": {"containers": [{"image": IMAGE}]}}}
        execution = {"name": job["name"] + "/executions/one", "runningCount": 0, "reconciling": True}
        with self.assertRaisesRegex(security.Incomplete, "cloud_run_reconciling"):
            security.job_records(job, lambda _: [execution], lambda _: [])
        execution.update(runningCount=1, reconciling=False)
        task = {"name": execution["name"] + "/tasks/one", "reconciling": True,
                "startTime": "2026-11-14T00:00:00Z", "containers": [{"image": IMAGE}]}
        with self.assertRaisesRegex(security.Incomplete, "cloud_run_reconciling"):
            security.job_records(job, lambda _: [execution], lambda _: [task])
        del task["startTime"]
        with self.assertRaisesRegex(security.Incomplete, "cloud_run_reconciling"):
            security.job_records(job, lambda _: [execution], lambda _: [task])
        execution.update(completionTime="2026-11-14T00:00:00Z", reconciling=True)
        self.assertEqual(len(security.job_records(job, lambda _: [execution], lambda _: [])), 1)

    def test_dedup_keeps_usage_but_does_not_merge_architectures(self):
        record = security.gke_records([pod()], [node()])[0]
        other_arch = dict(record, platform="linux/arm64")
        images = security.deduplicate([record, dict(record, resource="other"), other_arch])
        self.assertEqual(len(images), 2)
        self.assertEqual(len(images[0]["uses"]), 2)

    def test_pin_drift_and_missing_required_artifact_are_failures(self):
        records = security.gke_records([pod()], [node()])
        pins = {APP: {"image": APP + "@" + OTHER, "required": True}}
        self.assertEqual(security.pin_issues(records, pins, POLICY)[0]["code"], "git_pin_drift")
        self.assertEqual(security.pin_issues([], pins, POLICY)[0]["code"], "required_artifact_missing")

    def test_registries_of_every_scanned_project_are_first_party(self):
        policy = security.first_party_policy({"cloud_run": [{"project": "example-prod", "region": "europe-west1"},
                                                              {"project": "example-shared", "region": "europe-west1"}]})

        def codes(repository):
            record = {"image": repository + "@" + DIGEST, "resource": "gke/production/fixture"}
            return [issue["code"] for issue in security.pin_issues([record], {}, policy)]

        for repository in ("europe-west1-docker.pkg.dev/example-shared/tools/unreviewed",
                           "europe-west1-docker.pkg.dev/example-prod/site/unreviewed",
                           "europe-docker.pkg.dev/example-prod/site/unreviewed",
                           "gcr.io/example-prod/unreviewed",
                           "eu.gcr.io/example-prod/unreviewed"):
            with self.subTest(first_party=repository):
                self.assertEqual(codes(repository), ["first_party_git_pin_missing"])
        for repository in ("europe-west1-docker.pkg.dev/example-prod-mirror/site/image",
                           "europe-west1-docker.pkg.dev/other/example-prod/image",
                           "europe-west1-artifactregistry.gcr.io/gke-release/gke-release/pause",
                           "registry.example.com/example-prod/image",
                           "docker.io/library/example-prod"):
            with self.subTest(foreign=repository):
                self.assertEqual(codes(repository), [])

    def test_workflow_released_image_passes_only_as_a_revision_of_its_service(self):
        service = "projects/example-prod/locations/europe-west1/services/site-prod"
        repository = "europe-west1-docker.pkg.dev/example-prod/site/site"
        policy = security.first_party_policy({
            "cloud_run": [{"project": "example-prod", "region": "europe-west1"}],
            "workflow_releases": [{"repository": repository, "service": service,
                                   "workflow": "example/site/.github/workflows/site.yml"}]})

        def codes(resource, image=repository + "@" + DIGEST):
            return [issue["code"] for issue in security.pin_issues([{"image": image, "resource": resource}], {}, policy)]

        self.assertEqual(codes(service + "/revisions/site-prod-00042-abc"), [])
        # Every release is a new digest; the declaration names the owner, not one image.
        self.assertEqual(codes(service + "/revisions/site-prod-00043-def", repository + "@" + OTHER), [])
        for resource in ("gke/production/site",
                         service + "-copy/revisions/site-prod-copy-00001-abc",
                         service.replace("/services/", "/jobs/"),
                         service.replace("europe-west1", "europe-west4") + "/revisions/site-prod-00001-abc"):
            with self.subTest(resource=resource):
                self.assertEqual(codes(resource), ["first_party_git_pin_missing"])
        self.assertEqual(codes(service + "/revisions/site-prod-00042-abc", repository + "-preview@" + DIGEST),
                         ["first_party_git_pin_missing"], "another repository of the same registry is not released by the workflow")

    def test_first_party_policy_fails_closed_on_malformed_or_conflicting_declarations(self):
        scope = [{"project": "example-prod", "region": "europe-west1"}]
        service = "projects/example-prod/locations/europe-west1/services/site-prod"
        repository = "europe-west1-docker.pkg.dev/example-prod/site/site"
        good = {"repository": repository, "service": service, "workflow": "example/site/.github/workflows/site.yml"}
        security.first_party_policy({"cloud_run": scope, "workflow_releases": [good]})
        cases = {
            "releases are not a list": {"cloud_run": scope, "workflow_releases": good},
            "release is not an object": {"cloud_run": scope, "workflow_releases": [repository]},
            "unknown key": {"cloud_run": scope, "workflow_releases": [dict(good, digest=DIGEST)]},
            "missing owner workflow": {"cloud_run": scope, "workflow_releases": [{k: v for k, v in good.items() if k != "workflow"}]},
            "empty owner workflow": {"cloud_run": scope, "workflow_releases": [dict(good, workflow="")]},
            "repository carries a digest": {"cloud_run": scope, "workflow_releases": [dict(good, repository=repository + "@" + DIGEST)]},
            "repository outside the scanned projects": {"cloud_run": scope, "workflow_releases": [
                dict(good, repository="europe-west1-docker.pkg.dev/other/site/site")]},
            "service is a revision": {"cloud_run": scope, "workflow_releases": [dict(good, service=service + "/revisions/site-prod-00001-abc")]},
            "service is a job": {"cloud_run": scope, "workflow_releases": [dict(good, service=service.replace("/services/", "/jobs/"))]},
            "repository declared twice": {"cloud_run": scope, "workflow_releases": [good, dict(good, service=service + "-two")]},
            "repository also has a git pin": {"cloud_run": scope, "workflow_releases": [good],
                                              "pins": [{"repository": repository, "source": "site.tf"}]},
            "repository is a pin alias": {"cloud_run": scope, "workflow_releases": [good],
                                          "pins": [{"repository": repository + "-new", "repository_aliases": [repository], "source": "site.tf"}]},
            "no scanned project": {"cloud_run": []},
            "project is not a project id": {"cloud_run": [{"project": "Example/Prod", "region": "europe-west1"}]},
        }
        for name, config in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(security.Incomplete, "^invalid_first_party_policy$"):
                security.first_party_policy(config)

    def test_repository_configuration_covers_the_prod_registry_and_the_site_release(self):
        root = Path(__file__).resolve().parents[2]
        service = "projects/craftedsignal-prod/locations/europe-west1/services/feed-site-prod"
        site = "europe-west1-docker.pkg.dev/craftedsignal-prod/feed-site/feed-site"

        def codes(resource, image=site + "@" + DIGEST):
            return [issue["code"] for issue in security.pin_issues([{"image": image, "resource": resource}], {}, POLICY)]

        self.assertEqual(codes(service + "/revisions/feed-site-prod-00001-abc"), [])
        self.assertEqual(codes("gke/ti-bot/fixture"), ["first_party_git_pin_missing"])
        self.assertEqual(codes(service + "/revisions/feed-site-prod-00001-abc", site + "-unreviewed@" + DIGEST),
                         ["first_party_git_pin_missing"])
        self.assertEqual(codes("gke/production/fixture", "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/unreviewed@" + DIGEST),
                         ["first_party_git_pin_missing"])
        # The declaration exists because Terraform leaves this one image to the
        # site workflow. When Terraform owns the image again, pin it instead.
        module = (root / "terraform/modules/feed-site/main.tf").read_text()
        self.assertIn('repository_id = "feed-site"', module)
        self.assertRegex(module, r'name\s+= "feed-site-prod"')
        self.assertIn("ignore_changes = [template[0].containers[0].image", module)

    def test_repository_configuration_loads_all_seven_canonical_pins(self):
        root = Path(__file__).resolve().parents[2]
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        pins = security.load_pins(root, config)
        self.assertEqual(len(pins), 7)
        platform = json.loads((root / "k8s/charts/craftedsignal/release-prod.json").read_text())
        repository = platform["image"].split("@", 1)[0]
        self.assertEqual(pins[repository], {"image": platform["image"], "required": True})

    def test_operator_recovery_pod_is_checked_against_its_reviewed_record(self):
        root = Path(__file__).resolve().parents[2]
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        pins = security.load_pins(root, config)
        reviewed = json.loads((root / "tools/threat-bot-recovery/utility-record.json").read_text())["image"]["reference"]
        repository = reviewed.split("@", 1)[0]
        # Operators start the utility and the keeper by hand, so its absence is not a failure.
        self.assertEqual(pins[repository], {"image": reviewed, "required": False})

        def maintenance(image):
            item = pod()
            item["metadata"].update(name="operator-maintenance-example", namespace="ti-bot")
            item["status"]["containerStatuses"][0]["imageID"] = image
            return security.gke_records([item], [node()])

        utility = {repository: pins[repository]}
        self.assertEqual(security.pin_issues(maintenance(reviewed), utility, POLICY), [])
        self.assertEqual([issue["code"] for issue in security.pin_issues(maintenance(repository + "@" + OTHER), utility, POLICY)],
                         ["git_pin_drift"])
        unreviewed = repository.rsplit("/", 1)[0] + "/unreviewed-utility@" + DIGEST
        self.assertEqual([issue["code"] for issue in security.pin_issues(maintenance(unreviewed), utility, POLICY)],
                         ["first_party_git_pin_missing"])

    def test_temporal_pin_reads_the_approved_server_image_and_checks_all_roles(self):
        root = Path(__file__).resolve().parents[2]
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        entries = [pin for pin in config["pins"] if pin["source"] == "k8s/temporal/values-base.yaml"]
        self.assertEqual(len(entries), 1)
        pin = entries[0]
        repository = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/temporal-server"
        digest = "sha256:796e25828240efccfd314be506bfe852b7c156d6efe512fb0a69b3264b60e316"
        tag = "1.32.2-craftedsignal.5@" + digest
        self.assertEqual(pin, {"repository": repository, "source": "k8s/temporal/values-base.yaml",
                               "digest_marker": "tag: 1.32.2-craftedsignal.5@sha256:", "required": True})

        # Independently inspect the real server.image block, rather than a
        # digest elsewhere in this values file (such as the admin-tools pin).
        lines = (root / pin["source"]).read_text().splitlines()
        start = lines.index("server:") + 1
        end = next((i for i in range(start, len(lines)) if re.match(r"^[^ #]", lines[i])), len(lines))
        start = lines.index("  image:", start, end) + 1
        image = {}
        for line in lines[start:end]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if not line.startswith("    "):
                break
            match = re.fullmatch(r"    (repository|tag): ([^\s]+)", line)
            if match:
                self.assertNotIn(match[1], image)
                image[match[1]] = match[2]
        self.assertEqual(image, {"repository": repository, "tag": tag})
        pins = security.load_pins(root, {"pins": [pin]})
        expected = repository + "@" + digest
        self.assertEqual(pins, {repository: {"image": expected, "required": True}})

        pods = []
        roles = ("frontend", "history", "matching", "worker")
        for role in roles:
            item = pod()
            item["metadata"].update(namespace="temporal-system", name="temporal-" + role)
            item["spec"]["containers"][0].update(name=role, image=repository + ":" + tag)
            item["status"]["containerStatuses"][0].update(name=role, imageID="docker-pullable://" + expected)
            pods.append(item)
        records = security.gke_records(pods, [node()])
        self.assertEqual(security.pin_issues(records, pins, POLICY), [])
        images = security.deduplicate(records)
        self.assertEqual(len(images), 1)
        self.assertEqual({use["container"] for use in images[0]["uses"]}, set(roles))
        self.assertEqual(security.select_scan_images(images, config), (images, []), "our Temporal image must still be scanned")
        for index, role in enumerate(roles):
            with self.subTest(role=role):
                drift = list(records)
                actual = repository + "@" + OTHER
                drift[index] = dict(drift[index], image=actual)
                self.assertEqual(security.pin_issues(drift, pins, POLICY), [{"code": "git_pin_drift",
                    "resource": "gke/temporal-system/temporal-" + role, "expected": expected, "actual": actual}])
        self.assertEqual(security.pin_issues([], pins, POLICY), [{"code": "required_artifact_missing", "expected": expected}])
        unknown = repository + "-unreviewed@" + digest
        self.assertEqual(security.pin_issues([dict(records[0], image=unknown)], pins, POLICY), [
            {"code": "first_party_git_pin_missing", "resource": records[0]["resource"], "actual": unknown},
            {"code": "required_artifact_missing", "expected": expected}])

    def test_temporal_rejects_missing_malformed_wrong_release_and_ambiguous_source_pins(self):
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        entries = [pin for pin in config["pins"] if pin["source"] == "k8s/temporal/values-base.yaml"]
        self.assertEqual(len(entries), 1)
        pin = entries[0]
        marker = pin["digest_marker"]
        contents = ["", "tag: 1.32.2-craftedsignal.4\n", marker + "abc\n",
                    "tag: 1.32.2-craftedsignal.2@" + DIGEST + "\n",
                    marker + "a" * 64 + "\n" + marker + "b" * 64 + "\n"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / pin["source"]
            source.parent.mkdir(parents=True)
            for content in contents:
                with self.subTest(content=content):
                    source.write_text(content)
                    with self.assertRaisesRegex(security.Incomplete, "missing_or_ambiguous_git_pin"):
                        security.load_pins(root, {"pins": [pin]})

    def test_threat_bot_has_one_canonical_required_pin(self):
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        pin = next(p for p in config["pins"] if p["source"] == "k8s/threat-bot/deployment.yaml")
        repository = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot"
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            manifest = fixture / pin["source"]
            manifest.parent.mkdir(parents=True)
            manifest.write_text("image: " + repository + "@" + DIGEST + "\n")
            pins = security.load_pins(fixture, {"pins": [pin]})
            self.assertEqual(pins, {repository: {"image": repository + "@" + DIGEST, "required": True}})
            actual = {"image": repository + "@" + DIGEST, "resource": "gke/ti-bot/fixture"}
            self.assertEqual(security.pin_issues([actual], pins, POLICY), [])
            drift = dict(actual, image=repository + "@" + OTHER)
            self.assertEqual(security.pin_issues([drift], pins, POLICY)[0]["code"], "git_pin_drift")
            self.assertEqual(security.pin_issues([], pins, POLICY)[0]["code"], "required_artifact_missing")
            legacy = repository.rsplit("/", 1)[0] + "/ti-bot"
            issues = security.pin_issues([dict(actual, image=legacy + "@" + DIGEST)], pins, POLICY)
            self.assertEqual({item["code"] for item in issues}, {"first_party_git_pin_missing", "required_artifact_missing"})

    def test_threat_bot_rejects_missing_legacy_ambiguous_and_unapproved_pins(self):
        config = json.loads((Path(__file__).parent / "config.json").read_text())
        pin = next(p for p in config["pins"] if p["source"] == "k8s/threat-bot/deployment.yaml")
        prefix = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/"
        contents = ["", "image: " + prefix + "other@" + DIGEST + "\n",
                    "image: " + prefix + "ti-bot@" + DIGEST + "\n",
                    "image: " + prefix + "threat-bot@" + DIGEST + "\nimage: " + prefix + "threat-bot@" + OTHER + "\n"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / pin["source"]
            manifest.parent.mkdir(parents=True)
            for content in contents:
                manifest.write_text(content)
                with self.assertRaisesRegex(security.Incomplete, "missing_or_ambiguous_git_pin"):
                    security.load_pins(root, {"pins": [pin]})

    def test_pagination_is_complete_and_repeated_tokens_fail(self):
        client = security.ReadOnlyClient("unused", lambda *_: None)
        pages = iter([{"services": [{"name": "one"}], "nextPageToken": "next"}, {"services": [{"name": "two"}]}])
        client.get = lambda _: next(pages)
        self.assertEqual(len(client.list(REGION + "/services", "services")), 2)
        client.get = lambda _: {"nextPageToken": "same"}
        with self.assertRaises(security.Incomplete):
            client.list(REGION + "/services", "services")


class ReportTests(unittest.TestCase):
    def report(self):
        return {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {
            "RepoDigests": [IMAGE], "ImageConfig": {"architecture": "amd64", "os": "linux", "config": {"Env": ["PRIVATE_VALUE=never-output"]}}
        }, "Results": [{"Packages": [{"Name": "pkg"}], "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2026-0001", "PkgName": "pkg", "InstalledVersion": "1", "Severity": "HIGH", "FixedVersion": ""}
        ]}]}

    def test_unfixed_high_is_visible_and_image_configuration_is_redacted(self):
        report = security.sanitize_report(self.report(), IMAGE, "linux/amd64")
        self.assertEqual(report["high_critical"], 1)
        self.assertEqual(report["vulnerabilities"][0]["fixed_version"], "")
        self.assertNotIn("PRIVATE_VALUE", json.dumps(report))
        self.assertNotIn("Metadata", report)

    def test_mismatched_digest_architecture_or_empty_results_fail(self):
        for mutate in [
            lambda r: r["Metadata"].update(RepoDigests=[APP + "@" + OTHER]),
            lambda r: r["Metadata"]["ImageConfig"].update(architecture="arm64"),
            lambda r: r.update(Results=[]),
        ]:
            report = self.report()
            mutate(report)
            with self.assertRaises(security.Incomplete):
                security.sanitize_report(report, IMAGE, "linux/amd64")

    def test_missing_severity_is_incomplete_instead_of_silently_low_risk(self):
        report = self.report()
        del report["Results"][0]["Vulnerabilities"][0]["Severity"]
        with self.assertRaises(security.Incomplete):
            security.sanitize_report(report, IMAGE, "linux/amd64")

    def test_policy_fails_unfixed_high_and_missing_scan(self):
        reports = [security.sanitize_report(self.report(), IMAGE, "linux/amd64")]
        images = [{"image": IMAGE, "platform": "linux/amd64"}]
        summary = security.finish_summary(images, reports, [], {})
        self.assertTrue(summary["complete"])
        self.assertFalse(summary["passed"])
        self.assertEqual(summary["high_critical"], 1)
        self.assertFalse(security.finish_summary(images, [], [], {})["complete"])

    def test_database_age_is_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metadata.json"
            now = dt.datetime(2026, 11, 14, tzinfo=dt.timezone.utc)
            path.write_text(json.dumps({"Version": 2, "UpdatedAt": "2026-11-12T00:00:00Z"}))
            with self.assertRaises(security.Incomplete):
                security.verify_database(path, now)
            path.write_text(json.dumps({"Version": 2, "UpdatedAt": "2026-11-14T00:00:00Z"}))
            self.assertEqual(security.verify_database(path, now)["schema_version"], 2)


class CloudRunScopeTests(unittest.TestCase):
    def test_service_usage_get_is_fresh_strict_and_selects_only_scope_evidence(self):
        client = security.ReadOnlyClient("unit-private-token")
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.side_effect = [json.dumps({"name": "projects/123/services/run.googleapis.com", "state": state,
                                               "config": {"PRIVATE_VALUE": "never-persist"}}).encode()
                                     for state in ["ENABLED", "DISABLED"]]
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(security.urllib.request, "build_opener", return_value=opener):
            for state in ["ENABLED", "DISABLED"]:
                evidence = client.cloud_run_state("example")
                self.assertEqual(evidence["state"], state)
                self.assertEqual(set(evidence), {"state", "service", "checked_at"})
                self.assertNotIn("PRIVATE", json.dumps(evidence))
        self.assertEqual(opener.open.call_count, 2, "each inventory must obtain fresh service state")
        for call in opener.open.call_args_list:
            request = call.args[0]
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.full_url,
                             "https://serviceusage.googleapis.com/v1/projects/example/services/run.googleapis.com?fields=name,state")

    def test_unknown_service_states_and_permission_failures_are_incomplete_and_private(self):
        client = security.ReadOnlyClient("unit-private-token")
        response = mock.MagicMock()
        response.__enter__.return_value = response
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(security.urllib.request, "build_opener", return_value=opener):
            for state in [None, "STATE_UNSPECIFIED", "UNKNOWN", True, []]:
                response.read.return_value = json.dumps({"name": "projects/123/services/run.googleapis.com", "state": state}).encode()
                with self.assertRaisesRegex(security.Incomplete, "invalid_cloud_run_api_state"):
                    client.cloud_run_state("example")
            opener.open.side_effect = urllib.error.URLError("PRIVATE_RESPONSE unit-private-token")
            with self.assertRaisesRegex(security.Incomplete, "service_usage_api_failed") as caught:
                client.cloud_run_state("example")
            self.assertNotIn("PRIVATE", str(caught.exception))

    def test_disabled_scope_is_explicit_but_unknown_scope_never_passes(self):
        class Client:
            def __init__(self, state):
                self.state, self.calls = state, []
            def kube_list(self, kind):
                return [node()] if kind == "nodes" else [pod()]
            def cloud_run_state(self, project):
                self.calls.append(("state", project))
                if self.state == "DENIED":
                    raise security.Incomplete("service_usage_api_failed")
                return {"state": self.state, "service": "projects/123/services/run.googleapis.com", "checked_at": "2026-11-14T00:00:00Z"}
            def list(self, path, key):
                self.calls.append(("list", path))
                return []
        for state, applicable, issue_count in [("DISABLED", "not_applicable", 0), ("ENABLED", "applicable", 0),
                                                ("UNKNOWN", "incomplete", 1), ("DENIED", "incomplete", 1)]:
            with self.subTest(state=state):
                client = Client(state)
                records, issues, scopes = security.collect(client, {"cloud_run": [{"project": "example", "region": "europe-west1"}]})
                self.assertEqual(len(records), 1)
                self.assertEqual(len(issues), issue_count)
                self.assertEqual(scopes[0]["applicability"], applicable)
                self.assertEqual(scopes[0]["project"], "example")
                self.assertEqual(scopes[0]["region"], "europe-west1")
                self.assertEqual(len([c for c in client.calls if c[0] == "list"]), 2 if state == "ENABLED" else 0)
                images = security.deduplicate(records)
                summary = security.finish_summary(images, [{"high_critical": 0}], issues, {})
                self.assertEqual(summary["complete"], issue_count == 0)


class CloudRunRolloutTests(unittest.TestCase):
    """A deploy that happens to run during the scan is no finding."""

    SERVICE = REGION + "/services/site"
    SCOPE = {"cloud_run": [{"project": "example", "region": "europe-west1"}]}

    def collect(self, service_states, revision_states=({},), fail_reread=False):
        """Inventory one service whose successive reads are `service_states`."""
        test, pauses, reads = self, [], {"service": 0, "revision": 0}
        def answer(states, key, name, containers=None):
            state = dict(states[min(reads[key], len(states) - 1)], name=name)
            reads[key] += 1
            return dict(state, containers=containers) if containers else state
        traffic = [{"revision": "site-two", "percent": 100}]
        class Client:
            def kube_list(self, kind):
                return [node()] if kind == "nodes" else [pod()]
            def cloud_run_state(self, _project):
                return {"state": "ENABLED", "service": "projects/123/services/run.googleapis.com", "checked_at": "2026-12-23T00:00:00Z"}
            def list(self, path, key):
                return [dict(answer(service_states, "service", test.SERVICE), trafficStatuses=traffic)] if key == "services" else []
            def get(self, name):
                if name == test.SERVICE:
                    if fail_reread:
                        raise security.Incomplete("cloud_run_api_failed")
                    return dict(answer(service_states, "service", name), trafficStatuses=traffic)
                test.assertEqual(name, test.SERVICE + "/revisions/site-two")
                return answer(revision_states, "revision", name, [{"name": "web", "image": APP + "@" + OTHER}])
        records, issues, _ = security.collect(Client(), self.SCOPE, pause=pauses.append)
        served = [r["image"] for r in records if r["kind"] == "serving_revision"]
        return served, [issue["code"] for issue in issues], pauses, reads

    def test_scan_waits_for_a_service_that_is_being_deployed(self):
        rolling, done = {"reconciling": True}, {}
        served, issues, pauses, reads = self.collect([rolling, rolling, done])
        self.assertEqual((served, issues), ([APP + "@" + OTHER], []))
        self.assertEqual(pauses, [security.SETTLE_POLL_SECONDS] * 2)
        self.assertEqual(reads["service"], 3)

    def test_scan_waits_for_a_serving_revision_that_is_not_ready(self):
        served, issues, pauses, _ = self.collect([{}], [{"reconciling": True}, {}])
        self.assertEqual((served, issues), ([APP + "@" + OTHER], []))
        self.assertEqual(pauses, [security.SETTLE_POLL_SECONDS])

    def test_settled_services_cost_no_time(self):
        served, issues, pauses, reads = self.collect([{}])
        self.assertEqual((served, issues, pauses), ([APP + "@" + OTHER], [], []))
        self.assertEqual(reads, {"service": 1, "revision": 1})

    def test_rollout_that_does_not_finish_is_still_reported(self):
        allowance = security.SETTLE_WAIT_SECONDS // security.SETTLE_POLL_SECONDS
        served, issues, pauses, reads = self.collect([{"reconciling": True}])
        self.assertEqual((served, issues), ([], ["cloud_run_reconciling"]))
        self.assertEqual(len(pauses), allowance)
        self.assertEqual(reads["service"], allowance + 1)
        # The allowance is the scan's, not each resource's: a revision that
        # never becomes ready cannot add its own on top of the service's.
        served, issues, pauses, _ = self.collect([{"reconciling": True}] * 3 + [{}], [{"reconciling": True}])
        self.assertEqual((served, issues), ([], ["cloud_run_reconciling"]))
        self.assertEqual(len(pauses), allowance)

    def test_failed_or_foreign_reread_fails_closed(self):
        served, issues, pauses, _ = self.collect([{"reconciling": True}], fail_reread=True)
        self.assertEqual((served, issues, len(pauses)), ([], ["cloud_run_api_failed"], 1))
        class Other:
            def get(self, _name):
                return {"name": REGION + "/services/other"}
        with self.assertRaisesRegex(security.Incomplete, "unexpected_cloud_run_resource"):
            security.settled({"name": self.SERVICE, "reconciling": True}, Other().get, iter(range(3)), lambda _seconds: None)


class CommandBoundaryTests(unittest.TestCase):
    def test_main_publishes_explicit_disabled_scope_evidence_without_credentials(self):
        class Client:
            def kube_list(self, kind):
                return [node()] if kind == "nodes" else [pod()]
            def cloud_run_state(self, _project):
                return {"state": "DISABLED", "service": "projects/123/services/run.googleapis.com", "checked_at": "2026-11-14T00:00:00Z"}
            def list(self, *_args):
                raise AssertionError("disabled Cloud Run scope must not be enumerated")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            previous_sigterm = signal.getsignal(signal.SIGTERM)
            with mock.patch.object(sys, "argv", ["runtime-security", "--output", str(output)]), \
                    mock.patch.object(security, "run_command", return_value=b"unit-private-token"), \
                    mock.patch.object(security, "load_pins", return_value={}), \
                    mock.patch.object(security, "ReadOnlyClient", return_value=Client()), \
                    mock.patch.object(security, "scan_images", return_value=([{"high_critical": 0}], [], {})), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(security.main(), 0)
            self.assertEqual(signal.getsignal(signal.SIGTERM), previous_sigterm)
            inventory = json.loads((output / "inventory.json").read_text())
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(inventory["cloud_run_scopes"], summary["cloud_run_scopes"])
            self.assertEqual(len(summary["cloud_run_scopes"]), 2)
            self.assertTrue(all(s["applicability"] == "not_applicable" for s in summary["cloud_run_scopes"]))
            self.assertNotIn("unit-private-token", json.dumps([inventory, summary]))

    def test_timeout_cleans_descendant_after_command_leader_has_exited(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            child = ("import pathlib,time; p=pathlib.Path(" + repr(str(root)) + ");"
                     "(p/'ready').touch();time.sleep(0.6);(p/'leaked').touch()")
            leader = ("import subprocess,sys,time,pathlib; subprocess.Popen([sys.executable,'-c'," + repr(child) + "]);"
                      "p=pathlib.Path(" + repr(str(root / "ready")) + ");"
                      "\nwhile not p.exists(): time.sleep(0.005)\n")
            with self.assertRaisesRegex(security.Incomplete, "command_timeout"):
                security.run_command([sys.executable, "-c", leader], 0.2)
            self.assertTrue((root / "ready").exists())
            time.sleep(0.65)
            self.assertFalse((root / "leaked").exists(), "owned process group survived its exited leader")

    def test_sigterm_unwinds_main_and_removes_private_scratch_and_children(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            child = ("import pathlib,time; p=pathlib.Path(" + repr(str(root)) + ");"
                     "(p/'ready').touch();time.sleep(0.6);(p/'leaked').touch()")
            scanner = root / "scanner.py"
            scanner.write_text("import sys\nsys.path.insert(0," + repr(str(Path(security.__file__).parent)) + ")\n"
                "import runtime_security as s\nsaved=s.run_command\n"
                "s.load_pins=lambda *_:{}\n"
                "s.run_command=lambda *_:b'unit-private-token'\n"
                "s.collect=lambda *_:([],[],[])\n"
                "def scan(*args):\n"
                " saved([sys.executable,'-c'," + repr(child) + "],5)\n"
                " return [],[],{}\n"
                "s.scan_images=scan\nraise SystemExit(s.main())\n")
            process = subprocess.Popen([sys.executable, str(scanner), "--output", str(root / "output"),
                                        "--scratch", str(root / "scratch")],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 3
                while not (root / "ready").exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue((root / "ready").exists(), "offline command fixture did not start")
                process.send_signal(signal.SIGTERM)
                self.assertEqual(process.wait(timeout=3), 128 + signal.SIGTERM)
                self.assertFalse((root / "scratch").exists())
                summary = json.loads((root / "output" / "summary.json").read_text())
                self.assertFalse(summary["passed"])
                self.assertNotIn("unit-private-token", json.dumps(summary))
                time.sleep(0.65)
                self.assertFalse((root / "leaked").exists())
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()

    def test_preexisting_operator_scratch_path_is_not_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, scratch = root / "output", root / "operator-directory"
            scratch.mkdir()
            class Client:
                def kube_list(self, kind):
                    return [node()] if kind == "nodes" else [pod()]
                def list(self, _path, _key):
                    return []
                def cloud_run_state(self, _project):
                    return {"state": "ENABLED", "service": "projects/123/services/run.googleapis.com", "checked_at": "2026-11-14T00:00:00Z"}
            with mock.patch.object(sys, "argv", ["runtime-security", "--output", str(output), "--scratch", str(scratch)]), \
                    mock.patch.object(security, "run_command", return_value=b"unit-private-token"), \
                    mock.patch.object(security, "ReadOnlyClient", return_value=Client()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(security.main(), 1)
            self.assertTrue((output / "inventory.json").exists())
            self.assertTrue(scratch.is_dir(), "cleanup must only remove a path created by this invocation")

    def test_unexpected_scanner_version_is_rejected_before_fetch_or_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def wrong_version(args, timeout, env):
                if args == ["trivy", "--version"]:
                    return b"Version: 0.1.0\n"
                self.fail("unexpected tool must not download a DB or scan")
            with self.assertRaises(security.Incomplete):
                security.scan_images([], root, "unit-token", root, wrong_version)

    def test_timeout_and_nonzero_exit_do_not_disclose_stderr(self):
        for program, timeout in [("import time;time.sleep(1)", 0.02),
                                 ("import sys;sys.stderr.write('PRIVATE_RESPONSE');sys.exit(3)", 1)]:
            with self.assertRaises(security.Incomplete) as caught:
                security.run_command([sys.executable, "-c", program], timeout)
            self.assertNotIn("PRIVATE", str(caught.exception))

    def test_real_cli_boundary_uses_exact_digest_platform_and_redacts_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, scratch = root / "output", root / "private"
            output.mkdir(); scratch.mkdir()
            script = root / "fake_trivy.py"
            fixture = root / "fixture.json"
            fixture.write_text(json.dumps(ReportTests().report()))
            script.write_text('''import datetime,json,os,pathlib,sys
a=sys.argv[1:]
if a == ["--version"]:
 print("Version: 0.75.0");sys.exit(0)
cache=pathlib.Path(a[a.index("--cache-dir")+1])
if "--download-db-only" in a:
 (cache/"db").mkdir(parents=True)
 (cache/"db"/"metadata.json").write_text(json.dumps({"Version":2,"UpdatedAt":datetime.datetime.now(datetime.timezone.utc).isoformat()}))
 sys.exit(0)
assert a[a.index("--platform")+1] == "linux/amd64"
assert a[a.index("--image-src")+1] == "remote"
assert a[a.index("--scanners")+1] == "vuln"
assert "--ignore-unfixed=false" in a and "--list-all-pkgs" in a
assert pathlib.Path(a[a.index("--ignorefile")+1]).read_text() == ""
assert os.environ.get("TRIVY_IGNORE_UNFIXED") is None
assert a[-1] == json.loads(pathlib.Path(sys.argv[0]).with_name("fixture.json").read_text())["Metadata"]["RepoDigests"][0]
pathlib.Path(a[a.index("--output")+1]).write_text(pathlib.Path(sys.argv[0]).with_name("fixture.json").read_text())
''')
            def command(args, timeout, env):
                return security.run_command([sys.executable, str(script), *args[1:]], timeout, env)
            with mock.patch.dict("os.environ", {"TRIVY_IGNORE_UNFIXED": "true"}):
                reports, issues, _ = security.scan_images([{"image": IMAGE, "platform": "linux/amd64"}], output, "unit-private-token", scratch, command)
            self.assertEqual(issues, [])
            self.assertEqual(reports[0]["high_critical"], 1)
            published = (output / "scan-0.json").read_text()
            self.assertNotIn("PRIVATE_VALUE", published)
            self.assertNotIn("unit-private-token", published)
            self.assertFalse(list(scratch.glob("raw-*.json")))

    def test_inventory_keeps_observed_pods_when_another_pod_is_incomplete(self):
        ready, waiting = pod(), pod()
        waiting["metadata"]["name"] = "waiting"
        waiting["status"]["containerStatuses"] = []
        class Client:
            def kube_list(self, kind):
                return [node()] if kind == "nodes" else [ready, waiting]
        records, issues, scopes = security.collect(Client(), {"cloud_run": []})
        self.assertEqual(len(records), 1)
        self.assertEqual(len(issues), 1)
        self.assertEqual(scopes, [])


if __name__ == "__main__":
    unittest.main()
