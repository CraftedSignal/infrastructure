#!/usr/bin/env python3
"""Collect fixed read-only Kubernetes metadata and invoke the trusted reader-floor verifier."""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "k8s/threat-bot/release-prod.json"
RAW_PODS = "/api/v1/namespaces/ti-bot/pods?labelSelector=app.kubernetes.io%2Fname%3Dti-bot"
RESOURCE_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?")


def trusted_module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def private_file(path):
    stream = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")
    os.fchmod(stream.fileno(), 0o600)
    return stream


def collect(args):
    floor = trusted_module("trusted_floor", "tools/threat-bot-recovery/reader_floor.py")
    release = trusted_module("trusted_release", ".github/scripts/threat-bot-release.py")
    directory = Path(args.directory)
    if args.stage == "preapply":
        directory.mkdir(mode=0o700)
    floor.require(directory.is_dir() and not directory.is_symlink() and
                  stat.S_IMODE(directory.stat().st_mode) == 0o700 and directory.stat().st_uid == os.getuid())
    with private_file(directory / (args.stage + "-private.log")) as log:
        def run(command, output=log):
            subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output, stderr=log,
                           check=True, timeout=45)

        # The four applied manifests and release record must still be the checked-out Git bytes.
        run(["git", "diff", "--quiet", "HEAD", "--", "k8s/threat-bot/"])
        record, _ = floor.read(RECORD)
        release.validate(record)
        release.require_manual_reader(record)
        floor.require(record["status"] == "desired-manifest" and
                      record["image"] == {"repository": release.IMAGE, "digest": record["upstream"]["image_digest"]})
        image, source = release.IMAGE + "@" + record["upstream"]["image_digest"], record["source"]["sha"]
        common = ["--record", str(RECORD), "--binding", str(directory / "binding.json"),
                  "--expected-source", source, "--expected-image", image,
                  "--main-container", release.MAIN_CONTAINER, "--init-container", release.FLOOR_CONTAINER]

        def write(name, raw):
            with private_file(directory / name) as stream:
                stream.write(raw)

        def fetch(name, arguments):
            path = directory / name
            with private_file(path) as output:
                run(["kubectl", "--request-timeout=30s", *arguments], output)
            value, _ = floor.read(path)
            return value

        def get(name, resource, instance):
            floor.require(isinstance(instance, str) and RESOURCE_NAME.fullmatch(instance))
            return fetch(name, ["-n", floor.NAMESPACE, "get", resource, instance, "-o", "json"])

        if args.stage == "preapply":
            deployment, _ = release.yaml_structure(release.yaml_file_bytes(ROOT / "k8s/threat-bot/deployment.yaml"))
            configmap, _ = release.yaml_structure(release.yaml_file_bytes(ROOT / "k8s/threat-bot/configmap.yaml"))
            raw = configmap["data"][floor.BINDING_KEY].encode("utf-8")
            binding = floor.decode_binding(raw, image)
            write("desired-deployment.json", floor.canonical(deployment) + b"\n")
            write("desired-configmap.json", floor.canonical(configmap) + b"\n")
            write("binding.json", raw)
            get("current-deployment.json", "deployment", floor.DEPLOYMENT)
            get("pvc-before.json", "pvc", binding["pvc_name"])
            command = ["verify-binding", "--deployment", str(directory / "desired-deployment.json"),
                       "--current-deployment", str(directory / "current-deployment.json"),
                       "--configmap", str(directory / "desired-configmap.json"),
                       "--pvc", str(directory / "pvc-before.json"), "--proof", str(directory / "preproof.json")]
        else:
            _, raw = floor.read(directory / "binding.json", floor.MAX_BINDING)
            binding = floor.decode_binding(raw, image)
            get("deployment.json", "deployment", floor.DEPLOYMENT)
            get("configmap.json", "configmap", floor.CONFIGMAP)
            get("pvc-after.json", "pvc", binding["pvc_name"])
            pods = fetch("pods.json", ["get", "--raw", RAW_PODS])
            # Keep the actual complete PodList bytes. Select no pod from an old/new overlap.
            floor.require(pods["apiVersion"] == "v1" and pods["kind"] == "PodList" and
                          type(pods["items"]) is list and len(pods["items"]) == 1)
            meta = floor.metadata(pods["items"][0], "Pod", uid=True)
            owners = meta["ownerReferences"]
            floor.require(type(owners) is list and len(owners) == 1)
            owner = owners[0]
            name, uid = owner["name"], floor.identity(owner["uid"])
            floor.controller(meta, "ReplicaSet", name, uid)
            get("replicaset.json", "replicaset", name)
            command = ["verify-instance", "--deployment", str(directory / "deployment.json"),
                       "--configmap", str(directory / "configmap.json"), "--pvc", str(directory / "pvc-after.json"),
                       "--pods", str(directory / "pods.json"), "--replicaset", str(directory / "replicaset.json"),
                       "--binding-proof", str(directory / "preproof.json"), "--proof", str(directory / "postproof.json")]
        run([sys.executable, str(ROOT / "tools/threat-bot-recovery/reader_floor.py"), *command, *common])


def main():
    try:
        os.umask(0o077)
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("stage", choices=("preapply", "postapply"))
        parser.add_argument("--directory", required=True)
        args = parser.parse_args()
        collect(args)
        print("Reader floor " + args.stage + " metadata verified")
        return 0
    except Exception:
        print("Reader floor Kubernetes verification refused", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
