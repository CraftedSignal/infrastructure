#!/usr/bin/env python3
"""Prepare private operator evidence for a genuine public GHCR release; never write a registry or cluster."""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("threat_bot_release", ROOT / ".github/scripts/threat-bot-release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
CONFIG_SUCCESS = "Configuration valid for run (offline; remote access and model availability not checked)"
TRIVY_VERSION = release.OPERATOR_TRIVY_VERSION


class Runner:
    def __init__(self, directory):
        self.directory = directory

    def __call__(self, stage, command, output=None, env=None):
        with (self.directory / (stage + ".stderr")).open("xb") as error:
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=error, env=env, check=False)
        if result.returncode:
            raise ValueError(stage + " failed; inspect its private stderr file")
        if output:
            output.write_bytes(result.stdout)
            output.chmod(0o600)
        return result.stdout


def prepare(args, run=None, identity=release.operator_identity):
    release.require(release.VERSION.fullmatch(args.version), "use a stable vMAJOR.MINOR.PATCH release")
    directory = args.evidence_directory.resolve()
    release.require(ROOT not in directory.parents and directory != ROOT, "private evidence must be outside the repository")
    release.require(not args.evidence_directory.exists() and not args.evidence_directory.is_symlink(), "evidence destination already exists")
    revision, principal = identity(args.config)
    directory.mkdir(mode=0o700, parents=False)
    run = run or Runner(directory)
    # Avoid personal Docker/Podman registry helpers even when gh uses its default
    # OCI keychain. GitHub API authentication remains available for attestations.
    registry = directory / "anonymous-registry"
    registry.mkdir(mode=0o700)
    authfile = registry / "config.json"
    authfile.write_text('{"auths":{}}\n')
    authfile.chmod(0o600)
    environment = {key: value for key, value in os.environ.items() if not key.startswith("TRIVY_")}
    environment.pop("DOCKER_AUTH_CONFIG", None)
    environment.update(DOCKER_CONFIG=str(registry), REGISTRY_AUTH_FILE=str(authfile), GH_HOST="github.com")
    history_environment = dict(environment, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    identity_file = directory / "operator-identity.json"
    identity_file.write_bytes(release.json_bytes({"principal": principal, "infrastructure_sha": revision,
                                                "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}))
    identity_file.chmod(0o600)
    version_data = {"trivy": json.loads(run("trivy-version", ["trivy", "version", "--format", "json"], env=environment))}
    release.require(version_data["trivy"]["Version"] == TRIVY_VERSION, "use the reviewed Trivy version " + TRIVY_VERSION)
    for tool in ("gh", "skopeo", "podman"):
        version_data[tool] = run(tool + "-version", [tool, "--version"], env=environment).decode().strip()
    (directory / "tool-versions.json").write_bytes(release.json_bytes(version_data))
    info = json.loads(run("release", ["gh", "release", "view", args.version, "--repo", release.REPOSITORY,
                                     "--json", "tagName,isDraft,isPrerelease"], env=environment))
    release.require(info == {"tagName": args.version, "isDraft": False, "isPrerelease": False}, "release is not stable and published")
    run("download", ["gh", "release", "download", args.version, "--repo", release.REPOSITORY, "--pattern", "release-record.json",
                     "--pattern", "image-digest.txt", "--dir", str(directory)], env=environment)
    history = directory / "history.git"
    run("history-init", ["git", "init", "--bare", str(history)], env=history_environment)
    run("history-fetch", ["git", "-C", str(history), "fetch", "--no-tags", "https://github.com/" + release.REPOSITORY + ".git",
                          "refs/heads/main:refs/heads/main", "refs/tags/" + args.version + ":refs/tags/" + args.version], env=history_environment)
    source_sha = run("tag", ["git", "-C", str(history), "rev-parse", "--verify", "refs/tags/" + args.version + "^{commit}"], env=history_environment).decode().strip()
    main_sha = run("main", ["git", "-C", str(history), "rev-parse", "--verify", "refs/heads/main^{commit}"], env=history_environment).decode().strip()
    release.require(release.SHA.fullmatch(source_sha) and release.SHA.fullmatch(main_sha), "source history did not resolve full commits")
    run("ancestry", ["git", "-C", str(history), "merge-base", "--is-ancestor", source_sha, main_sha], env=history_environment)
    provenance = ["--repo", release.REPOSITORY, "--signer-workflow", release.REPOSITORY + "/.github/workflows/release.yml",
                  "--source-ref", "refs/heads/main", "--source-digest", source_sha, "--deny-self-hosted-runners", "--format", "json"]
    run("record-attestation", ["gh", "attestation", "verify", str(directory / "release-record.json"), *provenance],
        output=directory / "release-record-attestation.json", env=environment)
    upstream = json.loads((directory / "release-record.json").read_text())
    release.validate_upstream(upstream, args.version, source_sha)
    release.require((directory / "image-digest.txt").read_text().strip() == upstream["image"], "published digest file differs")
    run("image-attestation", ["gh", "attestation", "verify", "oci://" + upstream["image"], *provenance],
        output=directory / "image-attestation.json", env=environment)
    run("inspection", ["skopeo", "--override-os", "linux", "--override-arch", "amd64", "inspect", "--no-creds", "docker://" + upstream["image"]],
        output=directory / "inspection.json", env=environment)
    release.check_operator_inspection(json.loads((directory / "inspection.json").read_text()), upstream, release.GHCR_IMAGE)
    (directory / "trivy.yaml").write_text("{}\n")
    scan = ["trivy", "image", "--image-src", "remote", "--config", str(directory / "trivy.yaml"), "--ignorefile", os.devnull, "--secret-config", "",
            "--scanners", "vuln,secret", "--image-config-scanners", "secret", "--format", "json"]
    run("scan-full", [*scan, "--exit-code", "0", "--output", str(directory / "trivy-full.json"), upstream["image"]], env=environment)
    run("scan-policy", [*scan, "--pkg-types", "os,library", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--exit-code", "1",
                        "--output", str(directory / "trivy-policy.json"), upstream["image"]], env=environment)
    release.check_operator_scans(directory, upstream)
    run("pull", ["podman", "pull", "--authfile", str(authfile), "--platform", "linux/amd64", upstream["image"]], env=environment)
    image_id = run("image-id", ["podman", "image", "inspect", "--format", "{{.Id}}", upstream["image"]], env=environment).decode().strip()
    if release.HASH.fullmatch(image_id):
        image_id = "sha256:" + image_id
    release.require(release.DIGEST.fullmatch(image_id), "pull did not resolve an immutable local image ID")
    configuration = directory / "config.yaml"
    run("extract-config", ["ruby", "-ryaml", "-e", 'print YAML.safe_load(File.read(ARGV[0])).fetch("data").fetch("config.yaml")', str(args.config)],
        output=configuration, env=environment)
    isolated = ["podman", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--user=1000:1000",
                "--security-opt=no-new-privileges", "--http-proxy=false"]
    run("offline-version", [*isolated, image_id, "version"], output=directory / "offline-version.txt", env=environment)
    run("offline-config", [*isolated, "--env", "NOTIFIER_DISPATCH_TOKEN=offline-validation-placeholder",
                           "--env", "BRAVE_SEARCH_API_KEY=offline-validation-placeholder", "--volume", str(configuration) + ":/app/config.yaml:ro",
                           image_id, "-config", "/app/config.yaml", "config", "validate"], output=directory / "offline-config.txt", env=environment)
    release.require((directory / "offline-version.txt").read_text().strip() == "threat-bot " + args.version + " (" + source_sha + ")", "offline binary identity differs")
    release.require((directory / "offline-config.txt").read_text().strip() == CONFIG_SUCCESS, "offline configuration validation failed")
    # Recheck the actual credential and tracked tree after the potentially long
    # scan. No approval record is sealed against a changed tool/config commit.
    release.require(identity(args.config) == (revision, principal), "operator identity or tooling changed during preparation")
    names = set(release.OPERATOR_EVIDENCE) - {"source-proof.json", "mirror-inspection.json"}
    proof = {"repository": release.REPOSITORY, "tag": args.version, "revision": source_sha, "tag_sha": source_sha,
             "main_sha": main_sha, "main_contains_revision": True, "infrastructure_sha": revision,
             "config_sha256": release.digest(args.config), "reports": {name: release.digest(directory / name) for name in names}}
    (directory / "source-proof.json").write_bytes(release.json_bytes(proof))
    return release.digest(directory / "source-proof.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--evidence-directory", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(prepare(args))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        # Subprocess stderr and outputs stay in the private packet. Never echo
        # authentication material, configuration or scan findings to a terminal.
        print("Operator preparation failed: " + (str(error) if isinstance(error, ValueError) else type(error).__name__), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
