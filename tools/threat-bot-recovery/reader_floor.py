#!/usr/bin/env python3
"""Verify workflow-supplied floor metadata locally; never retrieve or mutate a workload."""
import argparse
from datetime import datetime, timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import sys
import uuid

NAMESPACE = DEPLOYMENT = "ti-bot"
CONFIGMAP = "ti-bot-config"
BINDING_KEY = "manual-publication-floor.json"
DATABASE = "/app/data/data.db"
TERMINATION_PATH = "/dev/termination-log"
MAX_JSON, MAX_BINDING, MAX_REPORT = 1024 * 1024, 16384, 3072
ORIGIN = "workflow_supplied_json_not_independently_fetched"
BINDING_CONTRACT = "manual-editorial-floor-instance-v1"
PROOF_CONTRACT = "manual-editorial-floor-infra-binding-v1"
REPORT_CONTRACT = "manual-editorial-reader-floor-v1"
HASH = re.compile(r"[0-9a-f]{64}\Z")
SOURCE = re.compile(r"[0-9a-f]{40}\Z")
ARGV = ["publication-reader-floor", "--db", DATABASE, "--binding-json", "/app/config/" + BINDING_KEY,
        "--pod-uid-env", "POD_UID", "--output", TERMINATION_PATH]
COUNTS = ("manual_intents", "unsupported_intent_modes", "typed_object_rows", "malformed_manual_intents", "orphan_typed_rows")
REPORT_KEYS = set(COUNTS) | set((
    "acceptance_keys_sha256", "binary_revision", "binary_version", "binding_json_sha256", "contract", "database",
    "expected_image", "instance_binding_verified_by_native_process", "journal_mode", "manual_state_sha256", "observed_at",
    "pod_uid", "pvc_name", "pvc_uid", "reader_capability", "reason", "schema_sha256", "sender_exclusion", "status",
    "unsupported_writable_allowed", "user_version", "zero_manual_state"))


def require(condition):
    if not condition:
        raise ValueError("refused")


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


def identity(value):
    require(isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0)
    return value


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value)
        value[key] = item
    return value


def decode(raw, limit):
    require(len(raw) <= limit)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                       parse_constant=lambda _: require(False))
    require(type(value) is dict)
    return value


def read(path, limit=MAX_JSON):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        raw = stream.read(limit + 1)
    return decode(raw, limit), raw


def metadata(value, kind, name=None, uid=False):
    require(value["kind"] == kind and value["apiVersion"] == ("apps/v1" if kind in ("Deployment", "ReplicaSet") else "v1"))
    return metadata_fields(value["metadata"], name, uid)


def metadata_fields(meta, name=None, uid=False):
    require(type(meta) is dict)
    require(meta["namespace"] == NAMESPACE and not meta.get("deletionTimestamp"))
    require(isinstance(meta["name"], str) and meta["name"] and (name is None or meta["name"] == name))
    if uid:
        identity(meta["uid"])
    return meta


def complete_pod_list(value):
    require(value["kind"] == "PodList" and value["apiVersion"] == "v1" and
            type(value["items"]) is list and len(value["items"]) == 1)
    listing = value.get("metadata", {})
    require(type(listing) is dict)
    remaining = listing.get("remainingItemCount", 0)
    require(("continue" not in listing or type(listing["continue"]) is str and listing["continue"] == "") and
            type(remaining) is int and remaining == 0)
    pod = value["items"][0]
    require(type(pod) is dict)
    # Native PodList entries may omit TypeMeta; any present declaration is exact.
    require(all(key not in pod or type(pod[key]) is str and pod[key] == expected
                for key, expected in (("kind", "Pod"), ("apiVersion", "v1"))))
    return pod, metadata_fields(pod["metadata"], uid=True)


def deployment(value, live=False):
    meta = metadata(value, "Deployment", DEPLOYMENT, live)
    require(type(value["spec"]["replicas"]) is int and value["spec"]["replicas"] == 1)
    require(value["spec"]["strategy"]["type"] == "Recreate")
    if live:
        require(integer(meta["generation"], 1) and type(value["status"]["observedGeneration"]) is int and
                value["status"]["observedGeneration"] == meta["generation"])
    return meta


def named(items, name):
    require(type(items) is list and all(type(x) is dict for x in items))
    require(len({x["name"] for x in items}) == len(items))
    return next(x for x in items if x["name"] == name)


def mount_path(value):
    require(isinstance(value, str) and value.startswith("/") and not value.startswith("//") and
            "\0" not in value and posixpath.normpath(value) == value)
    return value


def pod_spec(spec, args, binding):
    require(spec.get("automountServiceAccountToken") is False)
    require(len(spec["containers"]) == 1 and len(spec["initContainers"]) == 1 and not spec.get("ephemeralContainers"))
    main, init = named(spec["containers"], args.main_container), named(spec["initContainers"], args.init_container)
    require(main["image"] == init["image"] == args.expected_image)
    require(init.get("command", []) in ([], ["/app/threat-bot"]) and init["args"] == ARGV)
    require(init.get("terminationMessagePath") == TERMINATION_PATH and init.get("terminationMessagePolicy") == "File")
    require(not init.get("envFrom") and not init.get("restartPolicy") and not init.get("lifecycle"))
    require(len(init["env"]) == 1 and init["env"][0]["name"] == "POD_UID" and set(init["env"][0]) == {"name", "valueFrom"})
    field = init["env"][0]["valueFrom"]
    require(set(field) == {"fieldRef"} and set(field["fieldRef"]) <= {"fieldPath", "apiVersion"} and
            field["fieldRef"]["fieldPath"] == "metadata.uid" and field["fieldRef"].get("apiVersion", "v1") == "v1")
    require(len(init["volumeMounts"]) == 2)
    for container in (main, init):
        mounts = container["volumeMounts"]
        require(len({mount_path(x["mountPath"]) for x in mounts}) == len(mounts))
        for path, volume, readonly in (("/app/data", "data", False), ("/app/config", "config", True)):
            mount = next(x for x in mounts if x["mountPath"] == path)
            require(mount["name"] == volume and mount.get("readOnly", False) is readonly and
                    not set(mount) - {"name", "mountPath", "readOnly"})
            require(not any(x is not mount and (x["mountPath"].startswith(path + "/") or
                        path.startswith(x["mountPath"].rstrip("/") + "/")) for x in mounts))
    data = named(spec["volumes"], "data")
    config = named(spec["volumes"], "config")
    require(set(data) == {"name", "persistentVolumeClaim"} and set(config) == {"name", "configMap"})
    claim, mapping = data["persistentVolumeClaim"], config["configMap"]
    require(set(claim) <= {"claimName", "readOnly"} and claim["claimName"] == binding["pvc_name"] and claim.get("readOnly", False) is False)
    require(mapping["name"] == CONFIGMAP and mapping.get("optional", False) is False)
    if "items" in mapping:
        items = mapping["items"]
        require(type(items) is list and sum(x.get("key") == BINDING_KEY and x.get("path") == BINDING_KEY for x in items) == 1)
        require(sum(x.get("path") == BINDING_KEY for x in items) == 1)


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", value))
    base, dot, fraction = value[:-1].partition(".")
    if dot:
        base += "." + fraction[:6].ljust(6, "0")
    return datetime.fromisoformat(base + "+00:00")


def report(raw, terminated, args, binding, record, pod_uid):
    encoded = raw.encode("utf-8")
    require(len(encoded) <= MAX_REPORT and encoded.endswith(b"\n") and encoded.count(b"\n") == 1 and b"\r" not in encoded)
    value = decode(encoded, MAX_REPORT)
    require(set(value) == REPORT_KEYS)
    expected = dict(contract=REPORT_CONTRACT, reader_capability=record["upstream"]["reader_protocols"][0],
                    status="observed", reason="observed_not_a_writable_permit", binary_revision=args.expected_source,
                    binary_version=record["upstream"]["version"], expected_image=args.expected_image,
                    pod_uid=pod_uid, pvc_name=binding["pvc_name"], pvc_uid=binding["pvc_uid"],
                    binding_json_sha256=args.binding_sha)
    require(all(value[k] == v for k, v in expected.items()))
    require(value["instance_binding_verified_by_native_process"] is False and value["unsupported_writable_allowed"] is False)
    require(all(integer(value[k]) for k in COUNTS) and integer(value["user_version"]))
    require(all(value[k] == 0 for k in ("unsupported_intent_modes", "malformed_manual_intents", "orphan_typed_rows")))
    require(type(value["zero_manual_state"]) is bool and value["zero_manual_state"] == all(value[k] == 0 for k in COUNTS))
    require(all(isinstance(value[k], str) and HASH.fullmatch(value[k]) for k in
                ("acceptance_keys_sha256", "manual_state_sha256", "schema_sha256")))
    require(value["sender_exclusion"] in ("shared_lock_held_during_snapshot", "lock_absent_unknown"))
    require(value["journal_mode"] in ("wal", "delete", "truncate", "persist", "memory", "off"))
    db = value["database"]
    require(type(db) is dict and set(db) == {"path", "device", "inode", "size", "mtime_utc"} and db["path"] == DATABASE)
    require(integer(db["device"]) and integer(db["inode"], 1) and integer(db["size"], 1))
    timestamp(db["mtime_utc"])
    start, finish, observed = timestamp(terminated["startedAt"]), timestamp(terminated["finishedAt"]), timestamp(value["observed_at"])
    # Kubelet lifecycle timestamps may expose seconds while the native report includes nanoseconds.
    require(start <= finish and start <= observed < finish + timedelta(seconds=1))
    return value


def controller(meta, kind, name, uid):
    owners = meta["ownerReferences"]
    require(type(owners) is list and len(owners) == 1)
    owner = owners[0]
    require(owner.get("controller") is True and owner["kind"] == kind and owner["name"] == name and owner["uid"] == uid and
            owner["apiVersion"] == "apps/v1")


def decode_binding(raw, expected_image):
    """Decode the single authoritative five-key instance binding without I/O."""
    value = decode(raw, MAX_BINDING)
    require(set(value) == {"contract", "expected_image", "pvc_name", "pvc_uid", "database_path"})
    require(all(isinstance(x, str) and x and "\0" not in x for x in value.values()))
    require(value["contract"] == BINDING_CONTRACT and len(expected_image.encode()) <= 512)
    if value["expected_image"] != expected_image:
        raise ValueError("manual publication floor expected_image differs from released target; provide a reviewed matching configuration_revision")
    require(value["database_path"] == DATABASE and len(value["pvc_name"].encode()) <= 253)
    identity(value["pvc_uid"])
    return value


def verify(args):
    # This path is fixed in the trusted checkout; no candidate-provided module is imported.
    module = importlib.util.spec_from_file_location("trusted_release", Path(__file__).resolve().parents[2] / ".github/scripts/threat-bot-release.py")
    release = importlib.util.module_from_spec(module)
    module.loader.exec_module(release)
    record, _ = read(args.record)
    release.validate(record)
    require(record["schema_version"] in release.GHCR_SCHEMAS and record["status"] == "desired-manifest")
    upstream = record["upstream"]
    require(upstream["schema_version"] == release.UPSTREAM_READER_SCHEMA and upstream["reader_protocols"] == [release.MANUAL_READER_PROTOCOL])
    require(SOURCE.fullmatch(args.expected_source) and record["source"]["sha"] == args.expected_source)
    require(record["image"] == {"repository": release.IMAGE, "digest": upstream["image_digest"]} and
            args.expected_image == release.IMAGE + "@" + upstream["image_digest"])
    binding, raw = read(args.binding, MAX_BINDING)
    binding = decode_binding(raw, args.expected_image)
    args.binding_sha = sha(raw)
    pvc, _ = read(args.pvc)
    pvc_meta = metadata(pvc, "PersistentVolumeClaim", binding["pvc_name"], True)
    require(pvc_meta["uid"] == binding["pvc_uid"] and pvc["status"]["phase"] == "Bound")
    configmap, _ = read(args.configmap)
    config_meta = metadata(configmap, "ConfigMap", CONFIGMAP, args.stage == "verify-instance")
    data = configmap["data"]
    require(type(data) is dict and all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()) and not configmap.get("binaryData"))
    require(data[BINDING_KEY].encode("utf-8") == raw)
    dep, _ = read(args.deployment)
    meta = deployment(dep, args.stage == "verify-instance")
    pod_spec(dep["spec"]["template"]["spec"], args, binding)
    proof = dict(contract=PROOF_CONTRACT, schema_version=1, input_origin=ORIGIN,
                 source=args.expected_source, image=args.expected_image, version=upstream["version"],
                 binding_sha256=args.binding_sha, config_data_sha256=sha(canonical(data)),
                 pvc_name=binding["pvc_name"], pvc_uid=binding["pvc_uid"], namespace=NAMESPACE,
                 deployment_name=DEPLOYMENT, main_container=args.main_container, init_container=args.init_container)
    if args.stage == "verify-binding":
        current, _ = read(args.current_deployment)
        old = deployment(current, True)
        counts = {k: current["status"].get(k, 0) for k in ("replicas", "readyReplicas", "availableReplicas", "unavailableReplicas")}
        require(all(integer(x) for x in counts.values()))
        proof.update(deployment_uid=old["uid"], generation=old["generation"], old_counts=counts)
        return proof
    prior, prior_raw = read(args.binding_proof)
    require(set(prior) == set(proof) | {"deployment_uid", "generation", "old_counts"} and all(prior[k] == v for k, v in proof.items()))
    require(type(prior["schema_version"]) is int and integer(prior["generation"], 1) and meta["generation"] >= prior["generation"] and
            identity(prior["deployment_uid"]) == meta["uid"])
    require(set(prior["old_counts"]) == {"replicas", "readyReplicas", "availableReplicas", "unavailableReplicas"} and
            all(integer(x) for x in prior["old_counts"].values()))
    require(all(type(dep["status"][k]) is int and dep["status"][k] == 1 for k in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")))
    require(type(dep["status"].get("unavailableReplicas", 0)) is int and dep["status"].get("unavailableReplicas", 0) == 0)
    require(isinstance(config_meta["resourceVersion"], str) and config_meta["resourceVersion"])
    pods, _ = read(args.pods)
    pod, pod_meta = complete_pod_list(pods)
    selector = dep["spec"]["selector"]
    require(set(selector) == {"matchLabels"} and selector["matchLabels"] and
            all(pod_meta["labels"].get(k) == v for k, v in selector["matchLabels"].items()))
    pod_spec(pod["spec"], args, binding)
    require(pod["status"]["phase"] == "Running" and [x["status"] for x in pod["status"]["conditions"] if x["type"] == "Ready"] == ["True"])
    rs, _ = read(args.replicaset)
    rs_meta = metadata(rs, "ReplicaSet", uid=True)
    controller(pod_meta, "ReplicaSet", rs_meta["name"], rs_meta["uid"])
    controller(rs_meta, "Deployment", DEPLOYMENT, meta["uid"])
    revision = meta["annotations"]["deployment.kubernetes.io/revision"]
    require(isinstance(revision, str) and re.fullmatch(r"[1-9][0-9]*", revision) and rs_meta["annotations"]["deployment.kubernetes.io/revision"] == revision)
    for key, name in (("containerStatuses", args.main_container), ("initContainerStatuses", args.init_container)):
        require(len(pod["status"][key]) == 1)
        status = named(pod["status"][key], name)
        display = status["image"]
        # CRI may display its config ID here; spec image and imageID bind identity.
        require(type(display) is str and (display == args.expected_image or
                display.startswith("sha256:") and HASH.fullmatch(display[7:])))
        require(status["imageID"] in
                (args.expected_image, "docker-pullable://" + args.expected_image, "containerd://" + args.expected_image) and
                type(status["restartCount"]) is int and status["restartCount"] == 0 and status["ready"] is True)
    main = pod["status"]["containerStatuses"][0]
    init = pod["status"]["initContainerStatuses"][0]
    require(set(main["state"]) == {"running"} and set(init["state"]) == {"terminated"})
    terminated = init["state"]["terminated"]
    require(type(terminated["exitCode"]) is int and terminated["exitCode"] == 0 and terminated["reason"] == "Completed" and
            type(terminated.get("signal", 0)) is int and terminated.get("signal", 0) == 0)
    require(timestamp(main["state"]["running"]["startedAt"]) >= timestamp(terminated["finishedAt"]))
    observed = report(terminated["message"], terminated, args, binding, record, pod_meta["uid"])
    proof.update(contract="manual-editorial-floor-infra-instance-v1", deployment_uid=meta["uid"], generation=meta["generation"],
                 pod_uid=pod_meta["uid"], replicaset_uid=rs_meta["uid"], deployment_revision=revision,
                 binding_proof_sha256=sha(prior_raw), configmap_uid=config_meta["uid"],
                 native_report_sha256=sha(terminated["message"].encode("utf-8")), observed_at=observed["observed_at"],
                 sender_exclusion=observed["sender_exclusion"], native_snapshot_is_writable_permit=False)
    return proof


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("refused")


def main():
    try:
        parser = Parser(description=__doc__)
        stages = parser.add_subparsers(dest="stage", required=True, parser_class=Parser)
        for stage in ("verify-binding", "verify-instance"):
            child = stages.add_parser(stage)
            for name in ("record", "binding", "pvc", "configmap", "deployment", "expected-source", "expected-image", "main-container", "init-container"):
                child.add_argument("--" + name, required=True)
            for name in (("current-deployment",) if stage == "verify-binding" else ("binding-proof", "pods", "replicaset")):
                child.add_argument("--" + name, required=True)
            child.add_argument("--proof")
        args = parser.parse_args()
        proof = verify(args)
        if args.proof:
            with os.fdopen(os.open(args.proof, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(canonical(proof) + b"\n")
        print("Reader floor " + ("binding" if args.stage == "verify-binding" else "instance") + " verified")
        return 0
    except Exception:
        print("Reader floor verification refused", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
