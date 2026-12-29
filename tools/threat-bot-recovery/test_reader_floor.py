"""Pre-code CLI counterexamples; fixtures are workflow-supplied metadata, not API proof."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("reader_floor.py")
AR = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot"
SOURCE, DIGEST = "a" * 40, "sha256:" + "b" * 64
IMAGE, PROTOCOL = AR + "@" + DIGEST, "manual-editorial-publication-v1"
DEPLOY_UID = "11111111-1111-4111-8111-111111111111"
PVC_UID = "22222222-2222-4222-8222-222222222222"
POD_UID = "33333333-3333-4333-8333-333333333333"
RS_UID = "44444444-4444-4444-8444-444444444444"
ARGV = ["publication-reader-floor", "--db", "/app/data/data.db", "--binding-json",
        "/app/config/manual-publication-floor.json", "--pod-uid-env", "POD_UID",
        "--output", "/dev/termination-log"]


class ReaderFloorCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.binding = dict(contract="manual-editorial-floor-instance-v1", expected_image=IMAGE,
                            pvc_name="ti-bot-data", pvc_uid=PVC_UID, database_path="/app/data/data.db")
        self.binding_raw = json.dumps(self.binding, sort_keys=True) + "\n"
        self.record = dict(schema_version=2, status="desired-manifest", config_sha256="c" * 64,
                           source=dict(repository="CraftedSignal/threat-bot", sha=SOURCE),
                           image=dict(repository=AR, digest=DIGEST),
                           validator=dict(repository="CraftedSignal/infrastructure", sha="d" * 40, run_id="123"),
                           upstream=dict(schema_version=2, repository="CraftedSignal/threat-bot", version="v0.14.46",
                                         revision=SOURCE, image="ghcr.io/craftedsignal/threat-bot@" + DIGEST,
                                         image_digest=DIGEST, platform="linux/amd64", workflow=".github/workflows/release.yml",
                                         reader_protocols=[PROTOCOL]))
        mounts = [dict(name="data", mountPath="/app/data"),
                  dict(name="config", mountPath="/app/config", readOnly=True)]
        self.spec = dict(automountServiceAccountToken=False,
                         containers=[dict(name="ti-bot", image=IMAGE, volumeMounts=copy.deepcopy(mounts))],
                         initContainers=[dict(name="reader-floor", image=IMAGE, args=ARGV[:],
                             env=[dict(name="POD_UID", valueFrom=dict(fieldRef=dict(fieldPath="metadata.uid")))],
                             volumeMounts=copy.deepcopy(mounts), terminationMessagePath="/dev/termination-log",
                             terminationMessagePolicy="File")],
                         volumes=[dict(name="data", persistentVolumeClaim=dict(claimName="ti-bot-data")),
                                  dict(name="config", configMap=dict(name="ti-bot-config"))])
        self.target = dict(apiVersion="apps/v1", kind="Deployment", metadata=dict(name="ti-bot", namespace="ti-bot"),
                           spec=dict(replicas=1, strategy=dict(type="Recreate"),
                                     selector=dict(matchLabels={"app.kubernetes.io/name": "ti-bot"}),
                                     template=dict(metadata=dict(labels={"app.kubernetes.io/name": "ti-bot"}),
                                                   spec=copy.deepcopy(self.spec))))
        self.current = copy.deepcopy(self.target)
        self.current["metadata"].update(uid=DEPLOY_UID, generation=4)
        self.current["status"] = dict(observedGeneration=4, replicas=1, readyReplicas=0, unavailableReplicas=1)
        self.deployment = copy.deepcopy(self.target)
        self.deployment["metadata"].update(uid=DEPLOY_UID, generation=5,
                                          annotations={"deployment.kubernetes.io/revision": "8"})
        self.deployment["status"] = dict(observedGeneration=5, replicas=1, updatedReplicas=1, readyReplicas=1,
                                         availableReplicas=1, unavailableReplicas=0)
        self.configmap = dict(apiVersion="v1", kind="ConfigMap", metadata=dict(name="ti-bot-config", namespace="ti-bot"),
                              data={"config.yaml": "providers: private-sentinel\n", "manual-publication-floor.json": self.binding_raw})
        self.configmap["metadata"].update(uid="55555555-5555-4555-8555-555555555555", resourceVersion="123")
        self.pvc = dict(apiVersion="v1", kind="PersistentVolumeClaim",
                        metadata=dict(name="ti-bot-data", namespace="ti-bot", uid=PVC_UID), status=dict(phase="Bound"))
        self.summary = dict(contract="manual-editorial-reader-floor-v1", reader_capability=PROTOCOL,
                            binary_revision=SOURCE, binary_version="v0.14.46", status="observed",
                            reason="observed_not_a_writable_permit", observed_at="2026-12-29T15:40:01.123456789Z",
                            expected_image=IMAGE, pvc_name="ti-bot-data", pvc_uid=PVC_UID, pod_uid=POD_UID,
                            binding_json_sha256=hashlib.sha256(self.binding_raw.encode()).hexdigest(),
                            instance_binding_verified_by_native_process=False, unsupported_writable_allowed=False,
                            database=dict(path="/app/data/data.db", device=1, inode=2, size=4096,
                                          mtime_utc="2026-12-29T15:39:59Z"),
                            journal_mode="wal", user_version=11, sender_exclusion="lock_absent_unknown",
                            manual_intents=2, unsupported_intent_modes=0, typed_object_rows=3,
                            malformed_manual_intents=0, orphan_typed_rows=0, zero_manual_state=False,
                            manual_state_sha256="e" * 64, acceptance_keys_sha256="f" * 64, schema_sha256="a" * 64)
        self.pod = dict(apiVersion="v1", kind="Pod", metadata=dict(name="ti-bot-new", namespace="ti-bot", uid=POD_UID,
            labels={"app.kubernetes.io/name": "ti-bot"},
            ownerReferences=[dict(apiVersion="apps/v1", kind="ReplicaSet", name="ti-bot-new", uid=RS_UID, controller=True)]),
            spec=copy.deepcopy(self.spec), status=dict(phase="Running", conditions=[dict(type="Ready", status="True")],
                containerStatuses=[dict(name="ti-bot", image=IMAGE, imageID=IMAGE, restartCount=0, ready=True,
                                        state=dict(running=dict(startedAt="2026-12-29T15:40:03Z")))],
                initContainerStatuses=[dict(name="reader-floor", image=IMAGE, imageID=IMAGE, restartCount=0, ready=True,
                    state=dict(terminated=dict(exitCode=0, reason="Completed", startedAt="2026-12-29T15:40:00Z",
                                               finishedAt="2026-12-29T15:40:02Z", message="")))]))
        self.rs = dict(apiVersion="apps/v1", kind="ReplicaSet", metadata=dict(name="ti-bot-new", namespace="ti-bot", uid=RS_UID,
            annotations={"deployment.kubernetes.io/revision": "8"},
            ownerReferences=[dict(apiVersion="apps/v1", kind="Deployment", name="ti-bot", uid=DEPLOY_UID, controller=True)]))
        self.pods = dict(apiVersion="v1", kind="PodList", items=[self.pod])
        self.summary_raw = None

    def write(self, name, value):
        path = self.root / (name + ".json")
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        return path

    def run_cli(self, stage, *, proof=None):
        self.pod["status"]["initContainerStatuses"][0]["state"]["terminated"]["message"] = (
            self.summary_raw if self.summary_raw is not None else json.dumps(self.summary) + "\n")
        values = dict(record=self.record, binding=self.binding_raw, pvc=self.pvc, configmap=self.configmap,
                      deployment=self.target if stage == "verify-binding" else self.deployment)
        values.update({"current-deployment": self.current} if stage == "verify-binding" else
                      {"pods": self.pods, "replicaset": self.rs})
        command = [sys.executable, str(SCRIPT), stage, "--expected-source", SOURCE, "--expected-image", IMAGE,
                   "--main-container", "ti-bot", "--init-container", "reader-floor"]
        for key, value in values.items():
            command += ["--" + key, str(self.write(key, value))]
        if stage == "verify-instance":
            command += ["--binding-proof", str(self.root / "binding-proof.json")]
        if proof:
            command += ["--proof", str(self.root / proof)]
        return subprocess.run(command, capture_output=True, text=True)

    def good(self, stage="verify-binding", proof=None):
        result = self.run_cli(stage, proof=proof)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = "Reader floor binding verified\n" if stage == "verify-binding" else "Reader floor instance verified\n"
        self.assertEqual(result.stdout, expected)
        self.assertEqual(result.stderr, "")
        return result

    def refused(self, stage):
        result = self.run_cli(stage)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "Reader floor verification refused\n")

    def bind(self):
        self.good(proof="binding-proof.json")

    def test_preapply_broken_old_ready_and_postapply_positive_obligations_are_allowed(self):
        self.bind()
        self.good("verify-instance", proof="instance-proof.json")
        for name in ("binding-proof.json", "instance-proof.json"):
            self.assertEqual((self.root / name).stat().st_mode & 0o777, 0o600)
            proof = json.loads((self.root / name).read_text())
            self.assertEqual(proof["input_origin"], "workflow_supplied_json_not_independently_fetched")
            self.assertNotIn("private-sentinel", (self.root / name).read_text())

    def test_preapply_matrix(self):
        cases = [
            ("historical-zero-not-permit", lambda: self.record["upstream"].update(schema_version=1)),
            ("forged-historical-capability", lambda: self.record["upstream"].update(schema_version=1, reader_protocols=[PROTOCOL])),
            ("unknown-capability", lambda: self.record["upstream"].update(reader_protocols=["unknown"])),
            ("upstream-bool-schema", lambda: self.record["upstream"].update(schema_version=True)),
            ("wrong-source", lambda: self.record["source"].update(sha="e" * 40)),
            ("wrong-mirror-digest", lambda: self.record["image"].update(digest="sha256:" + "e" * 64)),
            ("wrong-pvc-uid", lambda: self.pvc["metadata"].update(uid=DEPLOY_UID)),
            ("missing-live-uid", lambda: self.current["metadata"].pop("uid")),
            ("unobserved-live-generation", lambda: self.current["status"].update(observedGeneration=3)),
            ("live-rolling-update", lambda: self.current["spec"]["strategy"].update(type="RollingUpdate")),
            ("two-live-replicas", lambda: self.current["spec"].update(replicas=2)),
            ("target-rolling-update", lambda: self.target["spec"]["strategy"].update(type="RollingUpdate")),
            ("bool-replicas", lambda: self.target["spec"].update(replicas=True)),
            ("different-init-image", lambda: self.target["spec"]["template"]["spec"]["initContainers"][0].update(image=IMAGE + "x")),
            ("provider-start-argv", lambda: self.target["spec"]["template"]["spec"]["initContainers"][0].update(args=["run"])),
            ("init-secret-env", lambda: self.target["spec"]["template"]["spec"]["initContainers"][0].update(envFrom=[{"secretRef": {"name": "x"}}])),
            ("forged-pod-uid-env", lambda: self.target["spec"]["template"]["spec"]["initContainers"][0].update(env=[{"name": "POD_UID", "value": POD_UID}])),
            ("service-account-token", lambda: self.target["spec"]["template"]["spec"].update(automountServiceAccountToken=True)),
            ("secret-mount-init", lambda: self.target["spec"]["template"]["spec"]["initContainers"][0]["volumeMounts"].append({"name": "secret", "mountPath": "/secret"})),
            ("wrong-output-policy", lambda: self.target["spec"]["template"]["spec"]["initContainers"][0].update(terminationMessagePolicy="FallbackToLogsOnError")),
            ("wrong-configmap", lambda: self.configmap["metadata"].update(name="caller-map")),
            ("binding-byte-mismatch", lambda: self.configmap["data"].update({"manual-publication-floor.json": self.binding_raw.rstrip()})),
            ("binding-duplicate-key", lambda: setattr(self, "binding_raw", self.binding_raw.replace('{', '{"contract":"duplicate",', 1))),
            ("binding-wrong-dbpath", lambda: setattr(self, "binding_raw", self.binding_raw.replace("/app/data/data.db", "/tmp/data.db"))),
            ("config-subpath", lambda: self.target["spec"]["template"]["spec"]["containers"][0]["volumeMounts"][1].update(subPath="other")),
        ]
        for name, mutate in cases:
            with self.subTest(case=name):
                self.setUp()
                mutate()
                self.refused("verify-binding")

    def test_postapply_matrix(self):
        cases = [
            ("actual-config-drift", lambda: self.configmap["data"].update({"config.yaml": "changed"})),
            ("rendered-configmap-not-actual", lambda: self.configmap["metadata"].pop("uid")),
            ("recreated-deployment-uid", lambda: self.deployment["metadata"].update(uid=PVC_UID)),
            ("stale-generation", lambda: self.deployment["metadata"].update(generation=3)),
            ("unobserved-generation", lambda: self.deployment["status"].update(observedGeneration=4)),
            ("not-ready-deployment", lambda: self.deployment["status"].update(readyReplicas=0)),
            ("old-pod-remains", lambda: self.pods["items"].append(copy.deepcopy(self.pod))),
            ("terminating-pod", lambda: self.pod["metadata"].update(deletionTimestamp="2026-12-29T15:40:04Z")),
            ("main-not-ready", lambda: self.pod["status"]["containerStatuses"][0].update(ready=False)),
            ("init-restart", lambda: self.pod["status"]["initContainerStatuses"][0].update(restartCount=1)),
            ("main-restart-bool", lambda: self.pod["status"]["containerStatuses"][0].update(restartCount=False)),
            ("wrong-init-image-id", lambda: self.pod["status"]["initContainerStatuses"][0].update(imageID="sha256:" + "b" * 64)),
            ("wrong-main-image-id", lambda: self.pod["status"]["containerStatuses"][0].update(imageID=AR + "@sha256:" + "e" * 64)),
            ("stacked-runtime-prefix", lambda: self.pod["status"]["containerStatuses"][0].update(imageID="docker-pullable://containerd://" + IMAGE)),
            ("init-nonzero", lambda: self.pod["status"]["initContainerStatuses"][0]["state"]["terminated"].update(exitCode=2)),
            ("wrong-rs-owner", lambda: self.rs["metadata"]["ownerReferences"][0].update(uid=PVC_UID)),
            ("stale-rs-revision", lambda: self.rs["metadata"]["annotations"].update({"deployment.kubernetes.io/revision": "7"})),
            ("refused-report", lambda: self.summary.update(status="refused", reason="database_read")),
            ("stale-pod-report", lambda: self.summary.update(pod_uid=DEPLOY_UID)),
            ("wrong-source-report", lambda: self.summary.update(binary_revision="unknown")),
            ("wrong-version-report", lambda: self.summary.update(binary_version="dev")),
            ("wrong-binding-hash", lambda: self.summary.update(binding_json_sha256="0" * 64)),
            ("bool-count", lambda: self.summary.update(manual_intents=False)),
            ("unsupported-mode", lambda: self.summary.update(unsupported_intent_modes=1)),
            ("orphan-row", lambda: self.summary.update(orphan_typed_rows=1)),
            ("malformed-intent", lambda: self.summary.update(malformed_manual_intents=1)),
            ("forged-zero", lambda: self.summary.update(zero_manual_state=True)),
            ("native-permit-claim", lambda: self.summary.update(unsupported_writable_allowed=True)),
            ("native-binding-claim", lambda: self.summary.update(instance_binding_verified_by_native_process=True)),
            ("unknown-field", lambda: self.summary.update(delivered=True)),
            ("missing-field", lambda: self.summary.pop("schema_sha256")),
            ("invalid-db-identity", lambda: self.summary["database"].update(inode=True)),
            ("stale-report-time", lambda: self.summary.update(observed_at="2026-12-29T15:39:00Z")),
            ("lock-unknown", lambda: self.summary.update(sender_exclusion="unknown")),
            ("oversize-before-decode", lambda: setattr(self, "summary_raw", " " * 3073)),
            ("truncated-report", lambda: setattr(self, "summary_raw", '{"status":"observed"')),
            ("duplicate-report-key", lambda: setattr(self, "summary_raw", json.dumps(self.summary).replace('{', '{"status":"refused",', 1))),
        ]
        for name, mutate in cases:
            with self.subTest(case=name):
                self.setUp()
                self.bind()
                mutate()
                self.refused("verify-instance")

    def test_valid_zero_shared_lock_and_runtime_prefix(self):
        self.bind()
        self.summary.update(manual_intents=0, typed_object_rows=0, zero_manual_state=True,
                            sender_exclusion="shared_lock_held_during_snapshot")
        for status in self.pod["status"]["containerStatuses"] + self.pod["status"]["initContainerStatuses"]:
            status["imageID"] = "docker-pullable://" + IMAGE
        self.good("verify-instance")

    def test_native_nanoseconds_fit_kubelet_second_precision_finish_time(self):
        self.bind()
        self.summary["observed_at"] = "2026-12-29T15:40:02.999999999Z"
        self.good("verify-instance")

    def test_native_rfc3339_fraction_domain_zero_through_nine_digits(self):
        for native_fraction, minimum_start in (
            ("", ""), (".1", ".100000"), (".12", ".120000"), (".123", ".123000"),
            (".1234", ".123400"), (".12345", ".123450"), (".123456", ".123456"),
            (".1234567", ".123456"), (".12345678", ".123456"), (".123456789", ".123456"),
        ):
            with self.subTest(fraction=native_fraction):
                self.setUp()
                self.bind()
                self.summary["observed_at"] = "2026-12-29T15:40:01" + native_fraction + "Z"
                self.summary["database"]["mtime_utc"] = self.summary["observed_at"]
                self.pod["status"]["initContainerStatuses"][0]["state"]["terminated"]["startedAt"] = (
                    "2026-12-29T15:40:01" + minimum_start + "Z")
                self.good("verify-instance")

    def test_native_timestamp_keeps_strict_utc_fraction_and_calendar_domain(self):
        for value in (
            "2026-12-29T15:40:01.1234567890Z", "2026-12-29T15:40:01.Z",
            "2026-12-29T15:40:01.123456+00:00", "2026-12-29T15:40:01.123456z",
            "2026-02-30T15:40:01.123456Z", "2025-02-29T15:40:01.123456Z",
            "2026-13-29T15:40:01.123456Z", "2026-12-29T24:40:01.123456Z",
            "2026-12-29T15:60:01.123456Z", "2026-12-29T15:40:60.123456Z",
        ):
            with self.subTest(timestamp=value):
                self.setUp()
                self.bind()
                self.summary["observed_at"] = "2026-12-29T15:40:01.123456Z"
                self.summary["database"]["mtime_utc"] = value
                self.refused("verify-instance")

    def test_duplicate_inventory_key_and_existing_proof_refused_without_public_details(self):
        self.bind()
        before = (self.root / "binding-proof.json").read_bytes()
        result = self.run_cli("verify-binding", proof="binding-proof.json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual((self.root / "binding-proof.json").read_bytes(), before)
        self.configmap = json.dumps(self.configmap).replace('{', '{"kind":"private-sentinel",', 1)
        self.refused("verify-binding")

    def test_private_proof_mode_is_exact_even_under_restrictive_umask(self):
        self.good()  # Create readable input files before changing the output-file umask.
        previous = os.umask(0o777)
        try:
            self.good(proof="restrictive-proof.json")
        finally:
            os.umask(previous)
        self.assertEqual((self.root / "restrictive-proof.json").stat().st_mode & 0o777, 0o600)

    def test_noncanonical_main_mounts_refuse_both_cli_stages(self):
        aliases = ("/app/./data", "/app//data", "/app/other/../data", "/app/./config",
                   "/app//config", "/app/../app/data", "//app/data", "/app/data/",
                   "/app/config/", "app/data", "/tmp/./unrelated", "/tmp/unrelated\0")
        for stage in ("verify-binding", "verify-instance"):
            for path in aliases:
                with self.subTest(stage=stage, path=path):
                    self.setUp()
                    if stage == "verify-instance":
                        self.bind()
                        spec = self.pod["spec"]
                    else:
                        spec = self.target["spec"]["template"]["spec"]
                    spec["containers"][0]["volumeMounts"].append(dict(name="shadow", mountPath=path))
                    spec["volumes"].append(dict(name="shadow", emptyDir={}))
                    self.refused(stage)

    def test_init_mount_aliases_refuse_both_cli_stages(self):
        for stage in ("verify-binding", "verify-instance"):
            for path in ("/app/./data", "/app//data", "/app/data/", "/app/other/../data"):
                with self.subTest(stage=stage, path=path):
                    self.setUp()
                    if stage == "verify-instance":
                        self.bind()
                        spec = self.pod["spec"]
                    else:
                        spec = self.target["spec"]["template"]["spec"]
                    spec["initContainers"][0]["volumeMounts"][0]["mountPath"] = path
                    self.refused(stage)

    def test_ordinary_canonical_main_mounts_remain_allowed(self):
        for spec in (self.target["spec"]["template"]["spec"], self.deployment["spec"]["template"]["spec"], self.pod["spec"]):
            for name, path in (("secrets", "/app/secrets"), ("tmp", "/tmp"), ("publisher-cache", "/app/cache")):
                spec["containers"][0]["volumeMounts"].append(dict(name=name, mountPath=path))
                spec["volumes"].append(dict(name=name, emptyDir={}))
        self.bind()
        self.good("verify-instance")

    def test_native_report_requires_exactly_one_final_lf(self):
        for label, frame in (
            ("missing", lambda text: text),
            ("two-final-lf", lambda text: text + "\n\n"),
            ("leading-lf", lambda text: "\n" + text + "\n"),
            ("interior-lf", lambda text: text.replace(",", ",\n", 1) + "\n"),
            ("crlf", lambda text: text + "\r\n"),
            ("space-after-final-lf", lambda text: text + "\n "),
            ("second-object", lambda text: text + "{}\n"),
        ):
            with self.subTest(frame=label):
                self.setUp()
                self.bind()
                self.summary_raw = frame(json.dumps(self.summary))
                self.refused("verify-instance")

    def test_incomplete_or_malformed_podlist_remaining_count_refused(self):
        for remaining in (1, True, False, -1, "0", None):
            with self.subTest(remaining=remaining):
                self.setUp()
                self.bind()
                self.pods["metadata"] = {"continue": "", "remainingItemCount": remaining}
                self.refused("verify-instance")

    def test_complete_podlist_explicit_zero_remaining_allowed(self):
        self.bind()
        self.pods["metadata"] = {"continue": "", "remainingItemCount": 0}
        self.good("verify-instance")

    def test_native_podlist_item_typemeta_may_be_absent_without_rewriting(self):
        for absent in (("kind", "apiVersion"), ("kind",), ("apiVersion",), ()):
            with self.subTest(absent=absent):
                self.setUp()
                self.bind()
                for key in absent:self.pod.pop(key)
                raw = json.dumps(self.pods).encode()
                self.good("verify-instance")
                self.assertEqual((self.root / "pods.json").read_bytes(), raw)

    def test_present_pod_item_typemeta_must_match_exactly(self):
        for key in ("kind", "apiVersion"):
            for value in (None, False, 0, [], {}, "wrong"):
                with self.subTest(key=key, value=value):
                    self.setUp()
                    self.bind()
                    self.pod[key] = value
                    self.refused("verify-instance")

    def test_standalone_resource_typemeta_remains_required(self):
        for resource in ("pvc", "configmap", "deployment", "rs"):
            for key in ("kind", "apiVersion"):
                with self.subTest(resource=resource, absent=key):
                    self.setUp()
                    self.bind()
                    getattr(self, resource).pop(key)
                    self.refused("verify-instance")

    def test_complete_podlist_continue_must_be_absent_or_empty_string(self):
        for value in ("next-page", None, False, 0, [], {}):
            with self.subTest(continuation=value):
                self.setUp()
                self.bind()
                self.pods["metadata"] = {"continue": value, "remainingItemCount": 0}
                self.refused("verify-instance")

    def test_cri_config_id_display_is_allowed_with_exact_runtime_identity(self):
        for prefix in ("", "docker-pullable://", "containerd://"):
            with self.subTest(runtime_prefix=prefix):
                self.setUp()
                self.bind()
                for key in ("containerStatuses", "initContainerStatuses"):
                    status = self.pod["status"][key][0]
                    status["image"] = "sha256:" + "c" * 64
                    status["imageID"] = prefix + IMAGE
                self.good("verify-instance")

    def test_cri_display_digest_never_overrides_spec_or_runtime_identity(self):
        for owner in ("containers", "initContainers", "containerStatuses", "initContainerStatuses"):
            with self.subTest(owner=owner):
                self.setUp()
                self.bind()
                for key in ("containerStatuses", "initContainerStatuses"):
                    self.pod["status"][key][0]["image"] = "sha256:" + "c" * 64
                if owner.endswith("Statuses"):
                    self.pod["status"][owner][0]["imageID"] = AR + "@sha256:" + "d" * 64
                else:
                    self.pod["spec"][owner][0]["image"] = AR + "@sha256:" + "d" * 64
                self.refused("verify-instance")

    def test_cri_display_shape_is_strict(self):
        invalid = (None, False, 0, [], {}, "arbitrary", AR + ":v1.2.3", "SHA256:" + "c" * 64,
                   "sha256:" + "C" * 64, "sha256:" + "c" * 63, "sha256:" + "c" * 65,
                   "sha256:" + "c" * 64 + "\n", "sha256:" + "c" * 64 + ":tag")
        for key in ("containerStatuses", "initContainerStatuses"):
            for value in ("missing", *invalid):
                with self.subTest(owner=key, display=value):
                    self.setUp()
                    self.bind()
                    status = self.pod["status"][key][0]
                    if value == "missing":status.pop("image")
                    else:status["image"] = value
                    self.refused("verify-instance")


if __name__ == "__main__":
    unittest.main()
