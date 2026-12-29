"""Run extracted trusted workflow blocks with synthetic API JSON, never a cluster/image proof."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ".github/workflows/deploy-threat-bot.yml"
WRAPPER = "tools/threat-bot-recovery/reader_floor_kube.py"
RAW_PODS = "/api/v1/namespaces/ti-bot/pods?labelSelector=app.kubernetes.io%2Fname%3Dti-bot"
PRIVATE = "PRIVATE_SYNTHETIC_API_SENTINEL"
PRE = "Verify reader floor binding before apply"
POST = "Verify reader floor instance after rollout"
PUBLISH = "Validate optional reader floor binding"


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def ruby_json(path):
    return json.loads(subprocess.check_output(["ruby", "-ryaml", "-rjson", "-e",
        "puts JSON.generate(YAML.safe_load(File.read(ARGV.fetch(0)), aliases: true))", str(path)], text=True))


class ReaderFloorWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.template = Path(cls.tmp.name) / "template"
        cls.template.mkdir()
        native = module("native_floor_fixture", ROOT / "tools/threat-bot-recovery/test_reader_floor.py")
        evolution = module("release_floor_fixture", ROOT / ".github/tests/threat_bot_ghcr_test.py")
        n = native.ReaderFloorCLI(); n.setUp(); cls.addClassCleanup(n.doCleanups)
        e = evolution.FloorReleaseEvolutionTest(); e.setUp(); cls.addClassCleanup(e.doCleanups)
        init = copy.deepcopy(n.spec["initContainers"][0])
        init["name"] = "publication-reader-floor"
        old = json.loads((ROOT / "k8s/threat-bot/release-prod.json").read_text())["image"]
        init["image"] = old["repository"] + "@" + old["digest"]
        block = subprocess.check_output(["ruby", "-rjson", "-ryaml", "-e",
            "print YAML.dump(JSON.parse(STDIN.read)).sub(/\\A---\\n/, '')"], input=json.dumps([init]), text=True)
        e.manifest.write_text(e.single.replace("      containers:\n", "      initContainers:\n" +
            "".join("        " + line for line in block.splitlines(keepends=True)) + "      containers:\n", 1))
        e.config.write_bytes(e.config_bytes() + ("  private-fixture: " + PRIVATE + "\n").encode())
        e.capture(); proposal = e.propose(); e.pin(proposal, strict=True)
        cls.upstream = e.record
        for name in (WORKFLOW, ".github/scripts/threat-bot-release.py", "tools/threat-bot-recovery/reader_floor.py", WRAPPER,
                     "k8s/threat-bot/pvc.yaml", "k8s/threat-bot/serviceaccount.yaml"):
            source = ROOT / name
            if source.exists():
                target = cls.template / name; target.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(source, target)
        for name in ("deployment.yaml", "configmap.yaml", "release-prod.json"):
            shutil.copyfile(proposal / name, cls.template / "k8s/threat-bot" / name)
        deployment = ruby_json(proposal / "deployment.yaml")
        deployment["metadata"].update(uid=n.deployment["metadata"]["uid"], generation=5)
        deployment["metadata"]["annotations"]["deployment.kubernetes.io/revision"] = "8"
        deployment["status"] = n.deployment["status"]
        configmap = ruby_json(proposal / "configmap.yaml")
        configmap["metadata"].update(uid=n.configmap["metadata"]["uid"], resourceVersion="123")
        pod = copy.deepcopy(n.pod)
        pod["spec"] = copy.deepcopy(deployment["spec"]["template"]["spec"])
        pod["status"]["initContainerStatuses"][0]["name"] = "publication-reader-floor"
        summary = copy.deepcopy(n.summary)
        summary["binary_version"] = cls.upstream["version"]
        summary["binding_json_sha256"] = hashlib.sha256(configmap["data"]["manual-publication-floor.json"].encode()).hexdigest()
        pod["status"]["initContainerStatuses"][0]["state"]["terminated"]["message"] = json.dumps(summary) + "\n"
        cls.api = dict(current=copy.deepcopy(n.current), deployment=deployment, configmap=configmap, pvc=n.pvc,
                       pods=dict(apiVersion="v1", kind="PodList", items=[pod]), replicaset=n.rs)
        cls.document = ruby_json(ROOT / WORKFLOW)
        cls.commit(cls.template)

    @staticmethod
    def commit(repo):
        for command in (["git", "init", "-q"], ["git", "add", "."],
                        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "commit", "-qm", "synthetic workflow inputs"]):
            subprocess.run(command, cwd=repo, check=True, capture_output=True)

    def setUp(self):
        self.tmp_case = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp_case.cleanup)
        self.root = Path(self.tmp_case.name)
        self.repo, self.runtime = self.root / "repo", self.root / "runner"
        shutil.copytree(self.template, self.repo)
        self.runtime.mkdir()
        self.api_case = copy.deepcopy(self.api)
        self.steps = self.document["jobs"]["deploy"]["steps"]
        self.transcript = []
        self.calls = self.root / "kubectl.jsonl"
        commands = self.root / "commands"; commands.mkdir()
        kube = commands / "kubectl"
        kube.write_text('''#!/usr/bin/env python3
import json,os,pathlib,sys
a=sys.argv[1:]; root=pathlib.Path(os.environ['FIXTURE_ROOT'])
with open(root/'kubectl.jsonl','a') as f:f.write(json.dumps(a)+'\\n')
api=json.loads((root/'api.json').read_text()); applied=(root/'applied').exists(); key=None
if a[:1]==['--request-timeout=30s']:a=a[1:]
if a==['apply','-f','k8s/threat-bot/configmap.yaml','-f','k8s/threat-bot/deployment.yaml','-f','k8s/threat-bot/pvc.yaml','-f','k8s/threat-bot/serviceaccount.yaml']:
 (root/'applied').write_text('yes');print('Applied');sys.exit(0)
if a==['rollout','status','deployment/ti-bot','-n','ti-bot','--timeout=12m']:
 sys.exit(0 if applied else 1)
if a==['get','pods','-n','ti-bot','-l','app.kubernetes.io/name=ti-bot']:print('ti-bot-new Running');sys.exit(0)
if a==['get','--raw','/api/v1/namespaces/ti-bot/pods?labelSelector=app.kubernetes.io%2Fname%3Dti-bot']:key='pods'
if a[:2]==['-n','ti-bot'] and len(a)==7 and a[2]=='get' and a[-2:]==['-o','json']:
 resource,name=a[3:5]
 key={('deployment','ti-bot'):'deployment' if applied else 'current',('configmap','ti-bot-config'):'configmap',('pvc','ti-bot-data'):'pvc',('replicaset','ti-bot-new'):'replicaset'}.get((resource,name))
failure=os.environ.get('FAIL_GET')
if key is None or failure==key or failure==('post-'+str(key)) and applied:
 print(os.environ['PRIVATE']);print(os.environ['PRIVATE'],file=sys.stderr);sys.exit(1)
print(json.dumps(api[key]))
''')
        kube.chmod(0o700)
        self.env = dict(os.environ, PATH=str(commands) + os.pathsep + os.environ["PATH"], RUNNER_TEMP=str(self.runtime),
                        GITHUB_WORKSPACE=str(self.repo), GITHUB_OUTPUT=str(self.root / "outputs"),
                        REQUESTED_VERSION="", CONFIGURATION_REVISION="", REPOSITORY_PRIVATE="false",
                        SOURCE_SHA="e" * 40, DIGEST_IMAGE="caller-value-must-not-authorize", FIXTURE_ROOT=str(self.root), PRIVATE=PRIVATE)
        self.addCleanup(self.artifacts, self.root, self.runtime, self.transcript, self._testMethodName)

    def artifacts(self, root, runtime, transcript, method):
        target = os.environ.get("THREAT_BOT_FLOOR_WORKFLOW_ARTIFACTS")
        if target:
            path = Path(target) / method / root.name
            path.mkdir(parents=True, mode=0o700)
            (path / "workflow-transcript.json").write_text(json.dumps(transcript, indent=2) + "\n")
            for name in ("api.json", "kubectl.jsonl"):
                if (root / name).exists():shutil.copyfile(root / name, path / name)
            if runtime.exists():shutil.copytree(runtime, path / "runner", dirs_exist_ok=True)
            for file in path.rglob("*"):
                if file.is_file():file.chmod(0o600)

    def step(self, name, job="deploy"):
        items = self.document["jobs"][job]["steps"]
        found = [step for step in items if step.get("name") == name]
        self.assertEqual(len(found), 1, "Missing unique workflow step: " + name)
        return found[0]

    def execute(self, name, job="deploy"):
        (self.root / "api.json").write_text(json.dumps(self.api_case))
        result = subprocess.run(["bash", "-c", self.step(name, job)["run"]], cwd=self.repo, env=self.env,
                                capture_output=True, text=True, timeout=30)
        self.transcript.append(dict(step=name, exit=result.returncode, stdout=result.stdout, stderr=result.stderr))
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        return result

    def flow(self):
        for name in ("Validate reviewed committed pin", PRE, "Apply committed manifests", "Verify Threat Bot readiness", POST):
            result = self.execute(name)
            if result.returncode:return result
            if name == "Validate reviewed committed pin":self.transcript.append(dict(step="synthetic-cloud-auth-boundary"))
        return result

    def native_message(self):
        return self.api_case["pods"]["items"][0]["status"]["initContainerStatuses"][0]["state"]["terminated"]

    def replace_config(self, raw):
        path = self.repo / "k8s/threat-bot/release-prod.json"
        record = json.loads(path.read_text()); old = record["config_sha256"]
        record["config_sha256"] = hashlib.sha256(raw).hexdigest()
        (self.repo / "k8s/threat-bot/configmap.yaml").write_bytes(raw)
        manifest = self.repo / "k8s/threat-bot/deployment.yaml"
        manifest.write_text(manifest.read_text().replace(old, record["config_sha256"]))
        path.write_text(json.dumps(record))

    def test_workflow_gates_precede_credentials_apply_and_success(self):
        pin = self.step("Validate reviewed committed pin")
        self.assertIn("--require-reader-floor-layout", pin["run"])
        self.assertLess(self.steps.index(pin), self.steps.index(self.step("Authenticate to Google Cloud")))
        self.assertLess(self.steps.index(self.step("Get GKE credentials")), self.steps.index(self.step(PRE)))
        self.assertLess(self.steps.index(self.step(PRE)), self.steps.index(self.step("Apply committed manifests")))
        self.assertLess(self.steps.index(self.step("Verify Threat Bot readiness")), self.steps.index(self.step(POST)))
        self.assertLess(self.steps.index(self.step(POST)), self.steps.index(self.step("Generate Deployment Summary")))
        publish = self.document["jobs"]["validate-release"]["steps"]
        self.assertLess(publish.index(self.step("Resolve only the attested immutable GHCR identity", "validate-release")), publish.index(self.step(PUBLISH, "validate-release")))
        self.assertIn("--if-present", self.step(PUBLISH, "validate-release")["run"])
        self.assertEqual(self.document["jobs"]["deploy"]["permissions"], {"contents": "read", "id-token": "write"})

    def test_capable_recovery_uses_private_complete_metadata_and_real_verifier(self):
        result = self.flow(); self.assertEqual(result.returncode, 0, result.stderr)
        folder = self.runtime / "threat-bot-reader-floor"
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertTrue((folder / "preproof.json").is_file())
        self.assertTrue((folder / "postproof.json").is_file())
        for file in folder.iterdir():self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual((folder / "binding.json").read_bytes(), self.api_case["configmap"]["data"]["manual-publication-floor.json"].encode())
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertIn(["--request-timeout=30s", "get", "--raw", RAW_PODS], calls)
        self.assertEqual(sum(call[:1] == ["apply"] for call in calls), 1)
        self.assertEqual(json.loads((folder / "preproof.json").read_text())["old_counts"]["readyReplicas"], 0)

    def test_native_podlist_omitted_item_typemeta_preserves_exact_api_bytes(self):
        for absent in (("kind", "apiVersion"), ("kind",), ("apiVersion",)):
            with self.subTest(absent=absent):
                self.setUp()
                for key in absent:self.api_case["pods"]["items"][0].pop(key)
                raw = (json.dumps(self.api_case["pods"]) + "\n").encode()
                result = self.flow()
                self.assertEqual(result.returncode, 0, result.stderr)
                folder = self.runtime / "threat-bot-reader-floor"
                self.assertTrue((folder / "postproof.json").is_file())
                self.assertEqual((folder / "pods.json").read_bytes(), raw)

    def test_invalid_native_podlist_refuses_before_replicaset_fetch(self):
        cases = [(key, value) for key in ("kind", "apiVersion") for value in (None, False, 0, [], {}, "wrong")]
        cases += [("continue", value) for value in ("next-page", None, False, 0)]
        cases += [("remainingItemCount", value) for value in (1, True, None, "0")]
        cases += [("additional-item", None), ("extra-owner", None)]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                self.setUp()
                pods = self.api_case["pods"]
                if key in ("kind", "apiVersion"):pods["items"][0][key] = value
                elif key in ("continue", "remainingItemCount"):pods.setdefault("metadata", {})[key] = value
                elif key == "additional-item":pods["items"].append(copy.deepcopy(pods["items"][0]))
                else:pods["items"][0]["metadata"]["ownerReferences"].append(copy.deepcopy(pods["items"][0]["metadata"]["ownerReferences"][0]))
                result = self.flow()
                self.assertNotEqual(result.returncode, 0)
                folder = self.runtime / "threat-bot-reader-floor"
                self.assertFalse((folder / "postproof.json").exists())
                calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
                self.assertFalse(any("replicaset" in call for call in calls))

    def test_cri_config_id_display_keeps_spec_and_runtime_identity_authoritative(self):
        for damage in (None, "main-spec", "init-spec", "main-id", "init-id"):
            with self.subTest(damage=damage):
                self.setUp()
                pod = self.api_case["pods"]["items"][0]
                for key in ("containerStatuses", "initContainerStatuses"):
                    pod["status"][key][0]["image"] = "sha256:" + "c" * 64
                if damage in ("main-spec", "init-spec"):
                    key = "containers" if damage == "main-spec" else "initContainers"
                    pod["spec"][key][0]["image"] = "sha256:" + "d" * 64
                if damage in ("main-id", "init-id"):
                    key = "containerStatuses" if damage == "main-id" else "initContainerStatuses"
                    pod["status"][key][0]["imageID"] = "sha256:" + "d" * 64
                result = self.flow()
                self.assertEqual(result.returncode == 0, damage is None, result.stderr)
                self.assertEqual((self.runtime / "threat-bot-reader-floor/postproof.json").exists(), damage is None)

    def test_unsupported_old_declaration_refuses_before_cloud_and_apply(self):
        path = self.repo / "k8s/threat-bot/release-prod.json"
        record = json.loads(path.read_text()); record["upstream"]["schema_version"] = 1
        record["upstream"].pop("reader_protocols"); path.write_text(json.dumps(record))
        config = copy.deepcopy(self.api_case["configmap"])
        config["data"].pop("manual-publication-floor.json")
        raw = subprocess.check_output(["ruby", "-rjson", "-ryaml", "-e", "print YAML.dump(JSON.parse(STDIN.read))"], input=json.dumps(config).encode())
        self.replace_config(raw)
        manifest = self.repo / "k8s/threat-bot/deployment.yaml"
        manifest.write_text(re.sub(r"      initContainers:\n.*?(?=      containers:\n)", "", manifest.read_text(), flags=re.S))
        self.commit(self.repo)
        result = self.execute("Validate reviewed committed pin")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_invalid_committed_target_never_applies(self):
        for damage in ("source", "binding", "init-image", "main-image", "mount-alias"):
            with self.subTest(damage=damage):
                self.setUp()
                manifest = self.repo / "k8s/threat-bot/deployment.yaml"
                if damage == "source":
                    path = self.repo / "k8s/threat-bot/release-prod.json"
                    record = json.loads(path.read_text()); record["source"]["sha"] = "e" * 40; path.write_text(json.dumps(record))
                if damage == "binding":
                    raw = (self.repo / "k8s/threat-bot/configmap.yaml").read_bytes().replace(b'"contract":', b'"unknown":', 1)
                    self.replace_config(raw)
                if damage in ("init-image", "main-image"):
                    image = "          image: " + self.upstream["image"].replace("ghcr.io/craftedsignal/threat-bot", "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot")
                    text = manifest.read_text()
                    location = text.index(image) if damage == "init-image" else text.rindex(image)
                    manifest.write_text(text[:location] + text[location:].replace("b" * 64, "e" * 64, 1))
                if damage == "mount-alias":manifest.write_text(manifest.read_text().replace("mountPath: /tmp", "mountPath: /app/./data", 1))
                self.commit(self.repo)
                result = self.flow(); self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "applied").exists())

    def test_preapply_metadata_failures_never_apply(self):
        cases = ("pvc-uid", "current-uid", "current-generation", "current-strategy", "current-replicas")
        for damage in cases:
            with self.subTest(damage=damage):
                self.setUp()
                if damage == "pvc-uid":self.api_case["pvc"]["metadata"]["uid"] = self.api_case["current"]["metadata"]["uid"]
                if damage == "current-uid":self.api_case["current"]["metadata"].pop("uid")
                if damage == "current-generation":self.api_case["current"]["status"]["observedGeneration"] = 3
                if damage == "current-strategy":self.api_case["current"]["spec"]["strategy"]["type"] = "RollingUpdate"
                if damage == "current-replicas":self.api_case["current"]["spec"]["replicas"] = 2
                result = self.flow(); self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "applied").exists())

    def test_postapply_refusal_survives_ready_one(self):
        cases = ("config-drift", "deployment-uid", "deployment-generation", "old-pod", "pod-source", "init-image", "main-image",
                 "rs-owner", "rs-revision", "missing-message", "refused-message", "no-newline", "extra-newline", "oversize", "mount-alias", "non-native-list")
        for damage in cases:
            with self.subTest(damage=damage):
                self.setUp(); pod = self.api_case["pods"]["items"][0]
                if damage == "config-drift":self.api_case["configmap"]["data"]["config.yaml"] += "changed"
                if damage == "deployment-uid":self.api_case["deployment"]["metadata"]["uid"] = self.api_case["pvc"]["metadata"]["uid"]
                if damage == "deployment-generation":self.api_case["deployment"]["status"]["observedGeneration"] = 4
                if damage == "old-pod":self.api_case["pods"]["items"].append(copy.deepcopy(pod))
                if damage == "pod-source":
                    message = json.loads(self.native_message()["message"]); message["binary_revision"] = "e" * 40
                    self.native_message()["message"] = json.dumps(message) + "\n"
                if damage in ("init-image", "main-image"):
                    key = "initContainerStatuses" if damage == "init-image" else "containerStatuses"
                    pod["status"][key][0]["imageID"] = "sha256:" + "b" * 64
                if damage == "rs-owner":self.api_case["replicaset"]["metadata"]["ownerReferences"][0]["uid"] = self.api_case["pvc"]["metadata"]["uid"]
                if damage == "rs-revision":self.api_case["replicaset"]["metadata"]["annotations"]["deployment.kubernetes.io/revision"] = "7"
                if damage == "missing-message":self.native_message()["message"] = ""
                if damage == "refused-message":self.native_message()["message"] = '{"status":"refused"}\n'
                if damage == "no-newline":self.native_message()["message"] = self.native_message()["message"].rstrip("\n")
                if damage == "extra-newline":self.native_message()["message"] += "\n"
                if damage == "oversize":self.native_message()["message"] = " " * 3072 + "\n"
                if damage == "mount-alias":pod["spec"]["containers"][0]["volumeMounts"].append(dict(name="tmp", mountPath="/app/./data"))
                if damage == "non-native-list":self.api_case["pods"]["kind"] = "List"
                result = self.flow(); self.assertNotEqual(result.returncode, 0)
                self.assertTrue((self.root / "applied").exists())
                self.assertFalse((self.runtime / "threat-bot-reader-floor/postproof.json").exists())

    def test_metadata_fetch_errors_remain_private_and_fail_closed(self):
        for resource in ("current", "pvc", "post-configmap", "pods", "replicaset"):
            with self.subTest(resource=resource):
                self.setUp(); self.env["FAIL_GET"] = resource
                result = self.flow(); self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.root / "applied").exists(), resource not in ("current", "pvc"))
                self.assertFalse((self.runtime / "threat-bot-reader-floor/postproof.json").exists())

    def test_binding_pvc_name_cannot_become_a_kubectl_option(self):
        raw = (self.repo / "k8s/threat-bot/configmap.yaml").read_bytes().replace(b'"pvc_name": "ti-bot-data"', b'"pvc_name": "--all-namespaces"', 1)
        self.replace_config(raw); self.commit(self.repo)
        result = self.flow(); self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "applied").exists())
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertFalse(any("--all-namespaces" in call for call in calls))

    def test_publish_checks_optional_exact_staged_binding_without_mutation(self):
        self.env.update(SOURCE_SHA=self.upstream["revision"], VERSION=self.upstream["version"])
        upstream = self.runtime / "upstream-release"; upstream.mkdir()
        (upstream / "release-record.json").write_text(json.dumps(self.upstream))
        config = self.runtime / "threat-bot-configmap.yaml"
        original = (self.repo / "k8s/threat-bot/configmap.yaml").read_bytes(); config.write_bytes(original)
        result = self.execute(PUBLISH, "validate-release"); self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(config.read_bytes(), original)
        for raw in (original.replace(b'"expected_image": "', b'"expected_image": "stale-', 1), original.replace(b'"contract":', b'"unknown":', 1)):
            config.write_bytes(raw); result = self.execute(PUBLISH, "validate-release")
            self.assertNotEqual(result.returncode, 0); self.assertEqual(config.read_bytes(), raw)
        historical = dict(self.upstream, schema_version=1); historical.pop("reader_protocols")
        (upstream / "release-record.json").write_text(json.dumps(historical))
        config.write_text("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ti-bot-config\n  namespace: ti-bot\ndata:\n  config.yaml: reviewed\n")
        result = self.execute(PUBLISH, "validate-release"); self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()
