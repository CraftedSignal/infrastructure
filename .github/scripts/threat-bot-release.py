#!/usr/bin/env python3
"""Validate a sealed candidate and prepare a non-mutating paired manifest/record proposal.

Python standard library plus the workflow's existing Ruby/Psych YAML runtime.
YAML input is bounded to 64KiB and a 10-second fixed-parser timeout. Never imports
candidate code, extracts image archives,
contacts a registry, or executes the application in a privileged job.
"""
import argparse
import base64
import binascii
import difflib
from datetime import datetime
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

REPOSITORY = "CraftedSignal/threat-bot"
INFRASTRUCTURE_REPOSITORY = "CraftedSignal/infrastructure"
CONFIGURATION_PATH = "k8s/threat-bot/configmap.yaml"
MAX_CONFIGURATION_BYTES = 65536
IMAGE = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot"
GHCR_IMAGE = "ghcr.io/craftedsignal/threat-bot"
VERSION = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
TOOLCHAIN = "go1.27.4"
GHCR_SCHEMAS = (2, 3)
UPSTREAM_READER_SCHEMA = 2
MANUAL_READER_PROTOCOL = "manual-editorial-publication-v1"
READER_PROTOCOLS_FIELD = "reader_protocols"
UPSTREAM_IDENTITY_FIELDS = (
    "schema_version", "repository", "version", "revision", "image", "image_digest", "platform", "workflow",
)
OPERATOR_TRIVY_VERSION = "0.76.2"
OPERATOR_EVIDENCE = (
    "release-record.json", "image-digest.txt", "release-record-attestation.json",
    "image-attestation.json", "inspection.json", "mirror-inspection.json",
    "trivy-full.json", "trivy-policy.json", "offline-version.txt",
    "offline-config.txt", "source-proof.json", "operator-identity.json", "tool-versions.json",
)
LEGACY_PINS = {
    "8c978278ab506cb3d9c2262401897488f9bc9f40": "sha256:9026a3131d94a7339ead29527f09783ef570433ab68c3ba981b32469995ce57b",
    "2f91b308f590f17870ac6dc909642bc5b5c74606": "sha256:6ae183d6748420a5828c551db4fb76c7f793e84210005f8294447606232d0a8a",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    require(path.is_file() and not path.is_symlink(), "expected regular file: " + str(path))
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def json_bytes(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def stage_configuration(args, run=subprocess.check_output):
    """Fetch one inert file only; candidate source is never checked out or run."""
    revision = args.configuration_revision or args.infrastructure_sha
    require(SHA.fullmatch(revision), "configuration revision must be a full lowercase commit SHA")
    require(not args.output.exists() and not args.output.is_symlink(), "configuration output already exists")
    if args.configuration_revision:
        # A GitHub commit lookup can resolve objects from a fork network. Require
        # this exact revision to be a branch head in the canonical repository.
        heads = run(["git", "ls-remote", "--heads", "--refs", "https://github.com/" + INFRASTRUCTURE_REPOSITORY + ".git"],
                    timeout=30, stderr=subprocess.PIPE)
        branch_heads = [line.split() for line in heads.splitlines()]
        require(len(heads) <= 1 << 20 and any(len(fields) == 2 and fields[0] == revision.encode() and
                fields[1].startswith(b"refs/heads/") for fields in branch_heads),
                "configuration revision is not a canonical repository branch head")
        response = run(["gh", "api", "--hostname", "github.com", "--method", "GET",
                        "repos/" + INFRASTRUCTURE_REPOSITORY + "/contents/" + CONFIGURATION_PATH,
                        "-f", "ref=" + revision], timeout=30, stderr=subprocess.PIPE)
        require(len(response) <= MAX_CONFIGURATION_BYTES * 2 + 16384, "configuration API response is too large")
        blob = json.loads(response)
        require(blob.get("type") == "file" and blob.get("path") == CONFIGURATION_PATH and
                blob.get("encoding") == "base64", "configuration must be the fixed regular ConfigMap file")
        require(type(blob.get("size")) is int and 0 < blob["size"] <= MAX_CONFIGURATION_BYTES,
                "configuration exceeds its bounded size")
        require(isinstance(blob.get("content"), str), "configuration content must be base64 text")
        try:
            data = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("configuration has invalid base64 content") from None
        require(len(data) == blob["size"], "configuration byte length differs from its Git blob")
        git_sha = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(blob.get("sha") == git_sha, "configuration bytes differ from their Git blob identity")
    else:
        canonical = Path(__file__).resolve().parents[2] / CONFIGURATION_PATH
        require(canonical.is_file() and not canonical.is_symlink(), "canonical configuration must be a regular file")
        with canonical.open("rb") as source:
            data = source.read(MAX_CONFIGURATION_BYTES + 1)
        require(0 < len(data) <= MAX_CONFIGURATION_BYTES, "canonical configuration exceeds its bounded size")
    with args.output.open("xb") as output:
        output.write(data)
    values = "revision=" + revision + "\n"
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.write(values)
    else:
        print(values, end="")


def commit_snapshot(source, source_sha):
    """Read a commit export, never the checkout's tracked or ignored files."""
    require(SHA.fullmatch(source_sha), "source must be a full commit")
    archive = subprocess.check_output([
        "git", "-C", str(source), "-c", "tar.umask=0022", "archive", "--format=tar", source_sha,
    ])
    files, directories = {}, set()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as stream:
        for member in stream:
            relative = Path(member.name.rstrip("/"))
            require(not relative.is_absolute() and ".." not in relative.parts, "unsafe commit export path")
            require(member.isfile() or member.isdir(), "commit export must contain only regular files and directories")
            name = relative.as_posix()
            require(name not in files and name not in directories, "duplicate commit export path")
            if member.isdir():
                directories.add(name)
            else:
                files[name] = (member.mode & 0o777, stream.extractfile(member).read())
    return files, directories


def context_identity(source, source_sha, context):
    files, directories = commit_snapshot(source, source_sha)
    actual_files, actual_directories = set(), set()
    for directory, child_directories, child_files in os.walk(context, followlinks=False):
        for name in child_directories + child_files:
            path = Path(directory) / name
            relative = path.relative_to(context).as_posix()
            require(not path.is_symlink(), "exported context contains a symbolic link: " + relative)
            if path.is_dir():
                actual_directories.add(relative)
            else:
                require(path.is_file(), "exported context contains a non-regular file: " + relative)
                actual_files.add(relative)
    require(actual_files == set(files) and actual_directories == directories,
            "exported context inventory differs from source commit (including untracked or ignored files)")
    inventory = {}
    for name, (mode, data) in files.items():
        path = context / name
        require(path.stat().st_mode & 0o777 == mode, "exported context file mode changed: " + name)
        expected_hash = hashlib.sha256(data).hexdigest()
        require(digest(path) == expected_hash, "exported context file contents changed: " + name)
        inventory[name] = {"mode": mode, "sha256": expected_hash}
    return hashlib.sha256(json_bytes({"files": inventory, "directories": sorted(directories)})).hexdigest()


def export(args):
    require(not args.context.exists() and not args.context.is_symlink(), "export destination already exists")
    files, directories = commit_snapshot(args.source, args.source_sha)
    args.context.mkdir(parents=True)
    for name in sorted(directories):
        (args.context / name).mkdir(parents=True, exist_ok=True)
    for name, (mode, data) in files.items():
        path = args.context / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
    print(context_identity(args.source, args.source_sha, args.context))


def check_context(args):
    print(context_identity(args.source, args.source_sha, args.context))


def validate(candidate):
    require(type(candidate["schema_version"]) is int, "candidate schema must be an integer")
    if candidate["schema_version"] in GHCR_SCHEMAS:
        validate_ghcr(candidate)
        return
    require(candidate["schema_version"] == 1, "unsupported candidate schema")
    source, builder, docker = candidate["source"], candidate["builder"], candidate["docker"]
    require(source["repository"] == REPOSITORY, "unexpected source repository")
    require(SHA.fullmatch(source["sha"]), "source must be a full commit")
    for name in ("go_mod_sha256", "go_sum_sha256"):
        require(HASH.fullmatch(source[name]), "invalid dependency hash")
    require(HASH.fullmatch(source["export_tree_sha256"]), "invalid exported tree identity")
    require(builder["repository"] == "CraftedSignal/infrastructure", "unexpected builder repository")
    require(SHA.fullmatch(builder["sha"]), "builder must be a full commit")
    require(re.fullmatch(r"[0-9]+", builder["run_id"]), "invalid workflow run ID")
    require(candidate["toolchain"] == TOOLCHAIN, "unexpected toolchain")
    require(HASH.fullmatch(candidate["config_sha256"]), "invalid configuration hash")
    require(HASH.fullmatch(docker["dockerfile_sha256"]), "invalid Dockerfile hash")
    require(DIGEST.fullmatch(docker["image_id"]), "invalid image ID")
    require(docker["platform"] == "linux/amd64", "unexpected target platform")
    require(docker["base_images"], "Dockerfile has no base images")
    for base in docker["base_images"]:
        require(base == "scratch" or re.fullmatch(r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}", base), "Docker base must be digest-pinned")


def validate_ghcr(candidate):
    source, upstream, validator = candidate["source"], candidate["upstream"], candidate["validator"]
    require(source["repository"] == REPOSITORY and SHA.fullmatch(source["sha"]), "invalid canonical source")
    validate_upstream(upstream, upstream["version"], source["sha"])
    require(validator["repository"] == "CraftedSignal/infrastructure" and SHA.fullmatch(validator["sha"]), "invalid validation identity")
    if candidate["schema_version"] == 2:
        require(re.fullmatch(r"[0-9]+", validator["run_id"]), "invalid validation run ID")
    else:
        require(set(validator) == {"kind", "repository", "sha", "principal_kind", "principal_sha256", "validated_at", "evidence"},
                "operator validation cannot claim a hosted run or unknown fields")
        require(validator["kind"] == "local-operator" and validator["principal_kind"] == "user" and
                HASH.fullmatch(validator["principal_sha256"]), "invalid private operator identity binding")
        require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", validator["validated_at"]),
                "operator validation requires a UTC timestamp")
        datetime.strptime(validator["validated_at"], "%Y-%m-%dT%H:%M:%SZ")
        require(set(validator["evidence"]) == set(OPERATOR_EVIDENCE), "operator evidence inventory differs")
        require(all(HASH.fullmatch(value) for value in validator["evidence"].values()), "invalid operator evidence hash")
    require(HASH.fullmatch(candidate["config_sha256"]), "invalid configuration hash")
    if "configuration" in candidate:
        configuration = candidate["configuration"]
        require(candidate["schema_version"] == 2 and set(configuration) == {"repository", "revision", "path"} and
                configuration["repository"] == INFRASTRUCTURE_REPOSITORY and
                SHA.fullmatch(configuration["revision"]) and configuration["path"] == CONFIGURATION_PATH,
                "invalid sealed configuration source")


def validate_upstream(upstream, version, source_sha):
    schema = upstream["schema_version"]
    require(type(schema) is int and schema in (1, UPSTREAM_READER_SCHEMA) and upstream["repository"] == REPOSITORY,
            "unexpected upstream repository or schema")
    if schema == UPSTREAM_READER_SCHEMA:
        require(set(upstream) == set(UPSTREAM_IDENTITY_FIELDS) | {READER_PROTOCOLS_FIELD},
                "unexpected upstream reader declaration fields")
        require(upstream[READER_PROTOCOLS_FIELD] == [MANUAL_READER_PROTOCOL],
                "unsupported upstream manual reader protocols")
    require(VERSION.fullmatch(upstream["version"]), "release must use a stable vMAJOR.MINOR.PATCH version")
    require(upstream["version"] == version, "requested release version differs")
    require(SHA.fullmatch(source_sha) and upstream["revision"] == source_sha, "release and source revision differ")
    require(DIGEST.fullmatch(upstream["image_digest"]), "invalid upstream digest")
    require(upstream["image"] == GHCR_IMAGE + "@" + upstream["image_digest"], "unexpected upstream image")
    require(upstream["platform"] == "linux/amd64" and upstream["workflow"] == ".github/workflows/release.yml", "unexpected release platform or workflow")


# Only validated public identity fields belong in a downloadable candidate.
def public_upstream_record(upstream):
    fields = UPSTREAM_IDENTITY_FIELDS
    if upstream["schema_version"] == UPSTREAM_READER_SCHEMA:
        fields += (READER_PROTOCOLS_FIELD,)
    return {name: upstream[name] for name in fields}


def resolve_ghcr(args):
    upstream = json.loads(args.release_record.read_text())
    validate_upstream(upstream, args.version, args.source_sha)
    output = "ghcr_image=" + upstream["image"] + "\nimage_digest=" + upstream["image_digest"] + "\n"
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(output)
    else:
        print(output, end="")


def normalize_docker_inspection(args):
    """Normalize Docker's local image metadata to the release inspection contract."""
    repository, separator, image_digest = args.image.partition("@")
    require(separator and repository == GHCR_IMAGE and DIGEST.fullmatch(image_digest),
            "inspection requires the canonical immutable GHCR reference")
    require(not args.output.exists() and not args.output.is_symlink(), "inspection output already exists")
    inspected = json.loads(args.inspection.read_text())
    require(isinstance(inspected, list) and len(inspected) == 1 and isinstance(inspected[0], dict),
            "Docker inspection must contain exactly one image")
    image = inspected[0]
    config = image.get("Config")
    require(isinstance(config, dict), "Docker inspection has no image configuration")
    labels = config.get("Labels") or {}
    require(isinstance(labels, dict), "Docker inspection labels are invalid")
    normalized = {
        "Name": repository,
        "Digest": image_digest,
        "Architecture": image.get("Architecture"),
        "Os": image.get("Os"),
        "Labels": labels,
    }
    args.output.write_bytes(json_bytes(normalized))


def capture_ghcr(args):
    """Bind attested upstream metadata to the inspected image and validated config.

    The workflow verifies GitHub attestations before running this command. This
    command validates their release contract; it does not replace verification.
    """
    upstream = json.loads(args.release_record.read_text())
    validate_upstream(upstream, args.version, args.source_sha)
    inspected = json.loads(args.inspection.read_text())
    candidate = {
        "schema_version": 2,
        "source": {"repository": REPOSITORY, "sha": args.source_sha},
        "upstream": public_upstream_record(upstream),
        "validator": {"repository": "CraftedSignal/infrastructure", "sha": args.infrastructure_sha, "run_id": args.run_id},
        "config_sha256": digest(args.config),
    }
    configuration_revision = getattr(args, "configuration_revision", None)
    if configuration_revision:
        candidate["configuration"] = {"repository": INFRASTRUCTURE_REPOSITORY,
                                      "revision": configuration_revision, "path": CONFIGURATION_PATH}
    validate(candidate)
    require(upstream["version"] == args.version, "requested release version differs")
    require(inspected["Digest"] == upstream["image_digest"], "inspected image differs from attested release digest")
    require(inspected["Architecture"] == "amd64" and inspected["Os"] == "linux", "unexpected inspected platform")
    labels = inspected["Labels"]
    for key, value in (("source", "https://github.com/" + REPOSITORY), ("revision", args.source_sha), ("version", args.version)):
        require(labels["org.opencontainers.image." + key] == value, "OCI label differs from release: " + key)
    if candidate["schema_version"] in GHCR_SCHEMAS:
        configuration_floor_binding(args.config, candidate, IMAGE + "@" + candidate["upstream"]["image_digest"])
    require(not args.bundle.exists(), "candidate destination already exists")
    args.bundle.mkdir(parents=True)
    (args.bundle / "candidate.json").write_bytes(json_bytes(candidate))
    names = ["candidate.json"]
    if configuration_revision:
        (args.bundle / "configmap.yaml").write_bytes(args.config.read_bytes())
        names.append("configmap.yaml")
    (args.bundle / "checksums.sha256").write_text("".join(digest(args.bundle / name) + "  " + name + "\n" for name in names))
    print(digest(args.bundle / "checksums.sha256"))


def operator_identity(config):
    """Observe the existing human credential and a clean committed tool/config tree."""
    root = Path(__file__).resolve().parents[2]
    def git(*arguments):
        return subprocess.check_output(["git", "-C", str(root), *arguments], stderr=subprocess.PIPE, text=True).strip()
    remote = git("remote", "get-url", "origin").removesuffix(".git")
    require(remote in ("https://github.com/CraftedSignal/infrastructure", "git@github.com:CraftedSignal/infrastructure"), "unexpected operator tooling repository")
    require(not git("status", "--porcelain", "--untracked-files=normal"), "operator tooling tree must be clean and committed")
    for path in (Path(__file__).resolve(), config.resolve()):
        git("ls-files", "--error-unmatch", path.relative_to(root).as_posix())
    revision = git("rev-parse", "HEAD")
    require(SHA.fullmatch(revision), "operator tooling needs a committed full SHA")
    for variable in ("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
                     "CLOUDSDK_AUTH_ACCESS_TOKEN", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"):
        require(not os.environ.get(variable), "operator capture forbids credential identity overrides")
    for name in ("auth/impersonate_service_account", "auth/access_token_file", "auth/credential_file_override"):
        value = subprocess.check_output(["gcloud", "config", "get-value", name], stderr=subprocess.PIPE, text=True).strip()
        require(value in ("", "(unset)", "None"), "operator capture requires the direct human credential")
    accounts = subprocess.check_output(["gcloud", "auth", "list", "--filter=status:ACTIVE", "--format=value(account)"], stderr=subprocess.PIPE, text=True).split()
    expected = os.environ.get("HUMAN_OPERATOR_EMAIL", "")
    require(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", expected) and not expected.endswith(".gserviceaccount.com"),
            "supply the authorized human identity privately through HUMAN_OPERATOR_EMAIL")
    require(accounts == [expected], "active credential differs from the private authorized human input")
    return revision, "user:" + accounts[0]


def check_operator_inspection(inspected, upstream, repository):
    require(inspected["Name"] == repository and inspected["Digest"] == upstream["image_digest"], "operator image repository or digest differs")
    require(inspected["Architecture"] == "amd64" and inspected["Os"] == "linux", "unexpected operator image platform")
    for key, value in (("source", "https://github.com/" + REPOSITORY), ("revision", upstream["revision"]), ("version", upstream["version"])):
        require(inspected["Labels"]["org.opencontainers.image." + key] == value, "operator OCI label differs: " + key)


def check_operator_scans(directory, upstream):
    versions = json.loads((directory / "tool-versions.json").read_text())
    require(versions["trivy"]["Version"] == OPERATOR_TRIVY_VERSION, "operator scan tool differs from reviewed version")
    for name in ("trivy-full.json", "trivy-policy.json"):
        report = json.loads((directory / name).read_text())
        require(report["SchemaVersion"] == 2 and report["ArtifactType"] == "container_image" and
                report["ArtifactName"] == upstream["image"] and isinstance(report["Results"], list),
                "scan does not identify the exact released image")
        for result in report["Results"]:
            require(not result.get("Secrets") and not result.get("Misconfigurations"), "operator scan contains secrets or misconfiguration findings")
            require(not any(v.get("Severity") in ("HIGH", "CRITICAL") and v.get("FixedVersion") for v in result.get("Vulnerabilities", [])),
                    "operator scan contains fixable high-risk findings")


def capture_ghcr_operator(args):
    """Record an explicit operator approval of real, previously verified evidence.

    The preparation tool verifies GitHub attestations and scans before registry
    writes. Evidence hashes provide integrity; they do not turn local approval
    into independent hosted validation or replace review of the actual outputs.
    """
    directory = args.evidence_directory.resolve()
    root = Path(__file__).resolve().parents[2]
    require(directory != root and root not in directory.parents and directory.is_dir() and
            directory.stat().st_mode & 0o077 == 0, "operator evidence must be a private directory outside the repository")
    require((directory / "operator-identity.json").stat().st_mode & 0o077 == 0, "operator identity file must remain private")
    proof_path = directory / "source-proof.json"
    require(HASH.fullmatch(args.preparation_sha256) and digest(proof_path) == args.preparation_sha256, "preparation seal differs")
    evidence = {name: digest(directory / name) for name in OPERATOR_EVIDENCE}
    upstream = json.loads((directory / "release-record.json").read_text())
    validate_upstream(upstream, args.version, args.source_sha)
    require((directory / "image-digest.txt").read_text().strip() == upstream["image"], "release digest asset differs")
    proof = json.loads(proof_path.read_text())
    require(proof["repository"] == REPOSITORY and proof["tag"] == args.version and proof["revision"] == args.source_sha and
            proof["tag_sha"] == args.source_sha and SHA.fullmatch(proof["main_sha"]) and proof["main_contains_revision"] is True,
            "release source ancestry proof differs")
    names = set(OPERATOR_EVIDENCE) - {"source-proof.json", "mirror-inspection.json"}
    require(proof["reports"] == {name: evidence[name] for name in names}, "evidence changed after pre-mirror validation")
    require(proof["config_sha256"] == digest(args.config), "configuration changed after operator validation")
    check_operator_inspection(json.loads((directory / "inspection.json").read_text()), upstream, GHCR_IMAGE)
    check_operator_inspection(json.loads((directory / "mirror-inspection.json").read_text()), upstream, IMAGE)
    check_operator_scans(directory, upstream)
    require((directory / "offline-version.txt").read_text().strip() == "threat-bot " + args.version + " (" + args.source_sha + ")", "offline binary identity differs")
    require((directory / "offline-config.txt").read_text().strip() == "Configuration valid for run (offline; remote access and model availability not checked)", "offline configuration validation missing")
    revision, principal = operator_identity(args.config)
    require(proof["infrastructure_sha"] == revision, "operator tooling changed after preparation")
    identity = json.loads((directory / "operator-identity.json").read_text())
    require(set(identity) == {"principal", "infrastructure_sha", "observed_at"} and
            identity["principal"] == principal and identity["infrastructure_sha"] == revision, "private operator identity differs")
    candidate = {
        "schema_version": 3, "source": {"repository": REPOSITORY, "sha": args.source_sha}, "upstream": public_upstream_record(upstream),
        "validator": {"kind": "local-operator", "repository": "CraftedSignal/infrastructure", "sha": revision, "principal_kind": "user",
                      "principal_sha256": hashlib.sha256(principal.encode()).hexdigest(),
                      "validated_at": identity["observed_at"], "evidence": evidence},
        "config_sha256": digest(args.config),
    }
    validate(candidate)
    if candidate["schema_version"] in GHCR_SCHEMAS:
        configuration_floor_binding(args.config, candidate, IMAGE + "@" + candidate["upstream"]["image_digest"])
    require(not args.bundle.exists(), "candidate destination already exists")
    args.bundle.mkdir(parents=True)
    (args.bundle / "candidate.json").write_bytes(json_bytes(candidate))
    (args.bundle / "checksums.sha256").write_text(digest(args.bundle / "candidate.json") + "  candidate.json\n")
    print(digest(args.bundle / "checksums.sha256"))


def capture(args):
    tree_hash = context_identity(args.source, args.source_sha, args.context)
    source = args.context
    go_mod = (source / "go.mod").read_text()
    require(re.search(r"^go 1\.27\.4$", go_mod, re.M), "go.mod and pinned toolchain differ")
    require(not re.search(r"^replace\b", go_mod, re.M), "deployment requires self-contained dependencies without replace directives")
    bases = re.findall(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", (source / "Dockerfile").read_text(), re.M | re.I)
    candidate = {
        "schema_version": 1,
        "source": {"repository": REPOSITORY, "sha": args.source_sha,
                   "export_tree_sha256": tree_hash,
                   "go_mod_sha256": digest(source / "go.mod"), "go_sum_sha256": digest(source / "go.sum")},
        "builder": {"repository": "CraftedSignal/infrastructure", "sha": args.infrastructure_sha, "run_id": args.run_id},
        "toolchain": args.toolchain,
        "config_sha256": digest(args.config),
        "docker": {"dockerfile_sha256": digest(source / "Dockerfile"), "base_images": bases,
                   "image_id": args.image_id, "platform": "linux/amd64"},
    }
    validate(candidate)
    args.bundle.mkdir(parents=True, exist_ok=True)
    (args.bundle / "candidate.json").write_bytes(json_bytes(candidate))
    checksums = "".join(digest(args.bundle / name) + "  " + name + "\n" for name in ("candidate.json", "image.tar"))
    (args.bundle / "checksums.sha256").write_text(checksums)
    print(digest(args.bundle / "checksums.sha256"))


def verify(args):
    require(HASH.fullmatch(args.checksums_sha256), "invalid checksum manifest identity")
    require(digest(args.bundle / "checksums.sha256") == args.checksums_sha256, "checksum manifest differs from validation job")
    candidate = json.loads((args.bundle / "candidate.json").read_text())
    names = ("candidate.json",) if candidate["schema_version"] in GHCR_SCHEMAS else ("candidate.json", "image.tar")
    if "configuration" in candidate:
        names += ("configmap.yaml",)
    expected = "".join(digest(args.bundle / name) + "  " + name + "\n" for name in names)
    require((args.bundle / "checksums.sha256").read_text() == expected, "artifact bytes do not match checksums")
    validate(candidate)
    if "configuration" in candidate:
        require(digest(args.bundle / "configmap.yaml") == candidate["config_sha256"], "sealed configuration differs from validated candidate")
        configuration_floor_binding(args.bundle / "configmap.yaml", candidate, IMAGE + "@" + candidate["upstream"]["image_digest"])
    require(candidate["source"]["sha"] == args.source_sha, "candidate source mismatch")
    if candidate["schema_version"] in GHCR_SCHEMAS:
        require(candidate["validator"]["sha"] == args.infrastructure_sha, "candidate validator mismatch")
        require(candidate["upstream"]["image_digest"] == args.image_id, "candidate upstream image mismatch")
    else:
        require(candidate["builder"]["sha"] == args.infrastructure_sha, "candidate builder mismatch")
        require(candidate["docker"]["image_id"] == args.image_id, "candidate image mismatch")
    print("Candidate artifact and provenance verified")



# Fixed trusted Ruby/Psych code; never evaluate candidate code or permit YAML classes/aliases.
YAML_STRUCTURE = r'''
require "yaml"
require "json"
raw = STDIN.read
stream = Psych.parse_stream(raw)
raise "one YAML document required" unless stream.children.length == 1 && stream.children[0].children.length == 1
images = []
walk = lambda do |node, path|
  raise "YAML aliases/tags/anchors unsupported" if node.is_a?(Psych::Nodes::Alias) || node.tag || (node.respond_to?(:anchor) && node.anchor)
  case node
  when Psych::Nodes::Mapping
    keys = {}
    node.children.each_slice(2) do |key, value|
      raise "unambiguous scalar keys required" unless key.is_a?(Psych::Nodes::Scalar) && !key.tag && !key.anchor && key.value != "<<" && !keys.key?(key.value)
      keys[key.value] = true
      child_path = path + [key.value]
      images << [child_path, value.start_line, value.end_line] if key.value == "image"
      walk.call(value, child_path)
    end
  when Psych::Nodes::Sequence
    node.children.each_with_index { |child, index| walk.call(child, path + [index]) }
  when Psych::Nodes::Scalar
  else
    raise "unsupported YAML node"
  end
end
walk.call(stream.children[0].children[0], [])
value = YAML.safe_load(raw)
plain = lambda do |item|
  if item.is_a?(Hash)
    raise "string mapping keys required" unless item.keys.all? { |key| key.is_a?(String) }
    item.each_value { |child| plain.call(child) }
  elsif item.is_a?(Array)
    item.each { |child| plain.call(child) }
  end
end
plain.call(value)
puts JSON.generate([value, images])
'''
MAIN_CONTAINER = "ti-bot"
FLOOR_CONTAINER = "publication-reader-floor"
YAML_TIMEOUT_SECONDS = 10


def yaml_file_bytes(path):
    require(path.is_file() and not path.is_symlink(), "YAML input must be a regular file")
    with path.open("rb") as source:
        raw = source.read(MAX_CONFIGURATION_BYTES + 1)
    require(0 < len(raw) <= MAX_CONFIGURATION_BYTES, "YAML input exceeds its bounded size")
    return raw


def yaml_structure(raw):
    """Use the workflow's Ruby/Psych runtime, bounded and without candidate classes."""
    require(0 < len(raw) <= MAX_CONFIGURATION_BYTES, "YAML input exceeds its bounded size")
    try:
        output = subprocess.check_output(["ruby", "-e", YAML_STRUCTURE], input=raw,
                                         stderr=subprocess.PIPE, timeout=YAML_TIMEOUT_SECONDS)
        return json.loads(output)
    except (OSError, subprocess.SubprocessError, ValueError):
        raise ValueError("Invalid or ambiguous YAML; Ruby with Psych is required (bounded 10-second parser)") from None


def managed_image_slots(manifest):
    """Identify only reviewed application/floor owners and their plain image-value spans."""
    deployment, images = yaml_structure(manifest.encode("utf-8"))
    require(type(deployment) is dict and deployment.get("apiVersion") == "apps/v1" and
            deployment.get("kind") == "Deployment", "expected one Deployment")
    pod = deployment["spec"]["template"]["spec"]
    require(type(pod) is dict, "expected a pod specification mapping")
    main = pod["containers"]
    require(type(main) is list and len(main) == 1 and type(main[0]) is dict and
            main[0].get("name") == MAIN_CONTAINER, "expected only the named application container")
    owners = [(MAIN_CONTAINER, ("spec", "template", "spec", "containers", 0, "image"), main[0])]
    if "initContainers" in pod:
        init = pod["initContainers"]
        require(type(init) is list and len(init) == 1 and type(init[0]) is dict and
                init[0].get("name") == FLOOR_CONTAINER, "expected only the named publication reader floor init")
        owners.append((FLOOR_CONTAINER, ("spec", "template", "spec", "initContainers", 0, "image"), init[0]))
    require(not pod.get("ephemeralContainers"), "unexpected ephemeral image owner")
    locations = {tuple(path): (start, end) for path, start, end in images}
    require(len(images) == len(owners) and set(locations) == {path for _, path, _ in owners},
            "unexpected or missing image owner")
    lines = manifest.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    slots = []
    for name, path, container in owners:
        start, end = locations[path]
        require(start == end, "managed image requires the reviewed single-line layout")
        match = re.fullmatch(r"          image: (europe-west1-docker\.pkg\.dev/craftedsignal-shared/craftedsignal/(?:ti-bot|threat-bot)@sha256:[0-9a-f]{64})(?:\n)?", lines[start])
        require(match is not None and container.get("image") == match[1], "managed image requires a plain immutable canonical reference")
        slots.append((name, match[1], offsets[start] + match.start(1), offsets[start] + match.end(1)))
    require(len({image for _, image, _, _ in slots}) == 1, "application and floor images must agree")
    return slots


def require_manual_reader(candidate):
    require(candidate["schema_version"] in GHCR_SCHEMAS and
            candidate["upstream"]["schema_version"] == UPSTREAM_READER_SCHEMA and
            candidate["upstream"][READER_PROTOCOLS_FIELD] == [MANUAL_READER_PROTOCOL],
            "deployment requires an attested manual reader protocol declaration")


def configuration_floor_binding(config, candidate, expected_image, required=False):
    """Validate decoded ConfigMap data without changing any staged Git-file byte."""
    value, _ = yaml_structure(yaml_file_bytes(config))
    data = value.get("data", {}) if type(value) is dict else {}
    present = type(data) is dict and "manual-publication-floor.json" in data
    require(present or not required, "reader floor layout requires the reviewed ConfigMap binding")
    if not present:
        return None
    require_manual_reader(candidate)
    metadata = value.get("metadata")
    require(value.get("apiVersion") == "v1" and value.get("kind") == "ConfigMap" and type(metadata) is dict and
            metadata.get("name") == "ti-bot-config" and metadata.get("namespace") == "ti-bot" and not value.get("binaryData") and
            all(type(key) is str and type(item) is str for key, item in data.items()),
            "invalid reader floor ConfigMap")
    # Fixed trusted checkout path; the helper remains the sole five-key schema owner.
    spec = importlib.util.spec_from_file_location("trusted_reader_floor", Path(__file__).resolve().parents[2] /
                                                   "tools/threat-bot-recovery/reader_floor.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper.decode_binding(data[helper.BINDING_KEY].encode("utf-8"), expected_image)


def check_reader_floor_binding(args):
    upstream = json.loads(args.release_record.read_text())
    validate_upstream(upstream, args.version, args.source_sha)
    candidate = {"schema_version": 2, "upstream": upstream}
    binding = configuration_floor_binding(args.config, candidate, IMAGE + "@" + upstream["image_digest"],
                                         required=not args.if_present)
    print("Reader floor binding verified" if binding is not None else "No reader floor binding declared (historical import only)")


def pod_label_block(manifest):
    matches = list(re.finditer(r"(^  template:\n    metadata:\n      labels:\n)((?:        [^\n]*\n|[ \t]*\n)+)", manifest, re.M))
    require(len(matches) == 1, "expected one pod template label block")
    # Keep the reviewed flat, plain-key layout. Quoted/escaped keys and YAML
    # aliases must not hide duplicate keys from the source-identity check.
    require(all(not line.strip() or re.fullmatch(r"        [A-Za-z0-9_./-]+: [^\n]+", line)
                for line in matches[0][2].splitlines()), "pod labels require unambiguous plain keys")
    return matches[0]


def pod_metadata(manifest):
    matches = list(re.finditer(r"(^  template:\n    metadata:\n)((?:      [^ \t\n][^\n]*\n|        [^ \t\n][^\n]*\n|[ \t]*\n)+)(?=    spec:\n)", manifest, re.M))
    require(len(matches) == 1, "expected one unambiguous pod metadata block")
    block = matches[0]
    lines, sections, current = block[2].splitlines(keepends=True), {}, None
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        heading = re.fullmatch(r"      (labels|annotations):\n", line)
        if heading:
            current = heading[1]
            require(current not in sections, "duplicate pod metadata section")
            sections[current] = {}
            continue
        item = re.fullmatch(r"        ([A-Za-z0-9_./-]+): ([^\n]+)\n", line)
        require(item is not None and current is not None, "pod metadata requires unambiguous flat plain keys")
        require(item[1] not in sections[current], "duplicate pod metadata key")
        sections[current][item[1]] = (item[2], index)
    require(tuple(sections) in (("labels",), ("labels", "annotations")), "unsupported pod metadata layout")
    return block, lines, sections


def set_pod_configuration_checksum(manifest, checksum):
    require(HASH.fullmatch(checksum), "invalid pod configuration checksum")
    block, lines, sections = pod_metadata(manifest)
    key = "threat-bot.craftedsignal.io/config-sha256"
    line = '        ' + key + ': "' + checksum + '"\n'
    annotations = sections.get("annotations")
    if annotations is None:
        lines += ["      annotations:\n", line]
    elif key in annotations:
        lines[annotations[key][1]] = line
    else:
        lines.append(line)
    return manifest[:block.start(2)] + "".join(lines) + manifest[block.end(2):]


def proposed_files(args):
    candidate = json.loads(args.candidate.read_text())
    validate(candidate)
    require(DIGEST.fullmatch(args.digest), "deployment requires a full image digest")
    if candidate["schema_version"] in GHCR_SCHEMAS:
        require(args.digest == candidate["upstream"]["image_digest"], "mirror must preserve upstream digest")
    require(digest(args.config) == candidate["config_sha256"], "configuration changed after candidate validation")
    manifest = yaml_file_bytes(args.manifest).decode("utf-8")
    source = candidate["source"]
    block = pod_label_block(manifest)
    labels, count = re.subn(r"^        app\.kubernetes\.io/version:[^\n]*\n",
                            '        app.kubernetes.io/version: "' + source["sha"] + '"\n', block[2], flags=re.M)
    require(count <= 1, "expected at most one pod source version label")
    if count == 0:
        labels += '        app.kubernetes.io/version: "' + source["sha"] + '"\n'
    manifest = manifest[:block.start(2)] + labels + manifest[block.end(2):]
    manifest = set_pod_configuration_checksum(manifest, candidate["config_sha256"])
    for key, value in (("source-repository", source["repository"]), ("source-revision", source["sha"])):
        pattern = r"^(    threat-bot\.craftedsignal\.io/" + key + r": ).+$"
        manifest, count = re.subn(pattern, lambda match: match[1] + '"' + value + '"', manifest, flags=re.M)
        require(count == 1, "expected exactly one source annotation: " + key)
    slots = managed_image_slots(manifest)
    target_image = IMAGE + "@" + args.digest
    configuration_floor_binding(args.config, candidate, target_image, required=len(slots) == 2)
    for _, _, start, end in sorted(slots, key=lambda slot: slot[2], reverse=True):
        manifest = manifest[:start] + target_image + manifest[end:]
    manifest, count = re.subn(r"^          # Source: .+$", "          # Source: " + source["repository"] + "@" + source["sha"] + ". Digest-pinned release.", manifest, flags=re.M)
    require(count == 1, "expected one source provenance comment")
    record = dict(candidate)
    if candidate["schema_version"] in GHCR_SCHEMAS:
        record["upstream"] = public_upstream_record(candidate["upstream"])
    record.update({"status": "desired-manifest", "image": {"repository": IMAGE, "digest": args.digest},
                   "note": "Git records deployment intent. Confirm workflow rollout success and running pod digest before claiming live deployment."})
    return manifest, json_bytes(record).decode()


def propose(args):
    """Write a review artifact only; never change the committed deployment inputs."""
    manifest, record = proposed_files(args)
    require(not args.output_directory.exists(), "proposal destination already exists")
    changes = [(args.manifest, "deployment.yaml", manifest.encode("utf-8")),
               (args.record, "release-prod.json", record.encode("utf-8"))]
    candidate = json.loads(args.candidate.read_text())
    current_config = getattr(args, "current_config", None)
    if "configuration" in candidate:
        require(current_config is not None, "sealed configuration must be included with its pin proposal")
        changes.append((current_config, "configmap.yaml", args.config.read_bytes()))
    else:
        require(current_config is None, "configuration proposal requires a sealed configuration source")
    patch = "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                    for path, name, content in changes
                    for line in difflib.unified_diff(path.read_bytes().decode("utf-8").splitlines(keepends=True), content.decode("utf-8").splitlines(keepends=True),
                        fromfile="a/k8s/threat-bot/" + name, tofile="b/k8s/threat-bot/" + name))
    args.output_directory.mkdir(parents=True)
    for _, name, content in changes:
        (args.output_directory / name).write_bytes(content)
    if "configuration" in candidate:
        require(digest(args.output_directory / "configmap.yaml") == candidate["config_sha256"], "proposed configuration bytes differ from sealed input")
    (args.output_directory / "threat-bot-release.patch").write_text(patch)
    print("Prepared a paired manifest, release record and any sealed configuration. Review and merge all proposed paths before a separate deployment.")


def validate_pin(args):
    """Resolve the committed tuple with no environment override or registry lookup."""
    manifest = yaml_file_bytes(args.manifest).decode("utf-8")
    record = json.loads(args.record.read_text())
    require(type(record["schema_version"]) is int and record["schema_version"] in (1, 2, 3), "unsupported release record schema")
    require(not args.require_ghcr or record["schema_version"] in GHCR_SCHEMAS,
            "deployment requires a reviewed GHCR release import")
    source, image = record["source"], record["image"]
    require(SHA.fullmatch(source["sha"]) and DIGEST.fullmatch(image["digest"]), "invalid committed source or digest")
    require(not args.require_canonical or record["status"] == "desired-manifest",
            "deployment requires a reviewed canonical release")
    if record["status"] == "legacy-current-manifest":
        # Exact reviewed historical tuples only; never invent missing provenance.
        require(source["repository"] == "CraftedSignal/ti-bot" and source["sha"] in LEGACY_PINS,
                "unrecognized legacy source")
        require(image["repository"] == IMAGE.replace("/threat-bot", "/ti-bot") and
                image["digest"] == LEGACY_PINS[source["sha"]], "unrecognized legacy image")
        require(all(record[key] is None for key in ("builder", "config_sha256", "docker", "toolchain")), "legacy provenance must remain unknown")
        require(all(source[key] is None for key in ("export_tree_sha256", "go_mod_sha256", "go_sum_sha256")), "legacy hashes must remain unknown")
    else:
        require(record["status"] == "desired-manifest", "unsupported release status")
        validate(record)
        require(image["repository"] == IMAGE, "unexpected image repository")
        if record["schema_version"] in GHCR_SCHEMAS:
            require(image["digest"] == record["upstream"]["image_digest"], "mirror must preserve upstream digest")
            labels = pod_label_block(manifest)[2]
            require(len(re.findall(r"^        app\.kubernetes\.io/version:", labels, re.M)) == 1 and
                    re.findall(r'^        app\.kubernetes\.io/version: "([^"\n]+)"$', labels, re.M) == [source["sha"]],
                    "pod version label and release record source differ")
        require(record["config_sha256"] == digest(args.config), "committed configuration differs from validated candidate")
        annotations = pod_metadata(manifest)[2].get("annotations", {})
        checksum = annotations.get("threat-bot.craftedsignal.io/config-sha256", (None,))[0]
        require(checksum == '"' + record["config_sha256"] + '"',
                "pod configuration checksum differs from validated candidate")
    digest_image = image["repository"] + "@" + image["digest"]
    slots = managed_image_slots(manifest)
    require(all(image == digest_image for _, image, _, _ in slots), "manifest and release record image differ")
    floor_required = len(slots) == 2 or args.require_reader_floor_layout
    require(not args.require_reader_floor_layout or len(slots) == 2, "production reader floor layout requires both named image owners")
    configuration_floor_binding(args.config, record, digest_image, required=floor_required)
    for key, value in (("source-repository", source["repository"]), ("source-revision", source["sha"])):
        require(re.findall(r"^[ \t]*threat-bot\.craftedsignal\.io/" + key + r': "([^"\n]+)"$', manifest, re.M) == [value],
                "manifest and release record source annotation differ")
    require(re.findall(r"^[ \t]*# Source: (.*)$", manifest, re.M) == [source["repository"] + "@" + source["sha"] + ". Digest-pinned release."],
            "manifest and release record source comment differ")
    if args.require_manual_reader:
        require(record["status"] == "desired-manifest", "deployment requires reviewed release intent")
        require_manual_reader(record)
    output = "image_digest=" + image["digest"] + "\ndigest_image=" + digest_image + "\n"
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(output)
    else:
        print(output, end="")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("export", "check-context", "capture", "stage-configuration", "resolve-ghcr", "normalize-docker-inspection", "capture-ghcr", "capture-ghcr-operator", "verify", "propose", "validate-pin", "check-reader-floor-binding"):
        sub = commands.add_parser(command, description=__doc__)
        sub.set_defaults(function=globals()[command.replace("-", "_")])
        if command == "stage-configuration":
            sub.add_argument("--configuration-revision", default="")
            sub.add_argument("--infrastructure-sha", required=True)
            sub.add_argument("--output", type=Path, required=True)
        if command in ("export", "check-context", "capture"):
            sub.add_argument("--source", type=Path, required=True)
            sub.add_argument("--context", type=Path, required=True)
        if command in ("export", "check-context"):
            sub.add_argument("--source-sha", required=True)
        if command in ("capture", "capture-ghcr", "verify"):
            sub.add_argument("--bundle", type=Path, required=True)
            for name in ("source-sha", "infrastructure-sha"):
                sub.add_argument("--" + name, required=True)
        if command in ("capture", "verify"):
            sub.add_argument("--image-id", required=True)
        if command == "capture":
            sub.add_argument("--toolchain", required=True)
        if command in ("capture", "capture-ghcr"):
            sub.add_argument("--run-id", required=True)
        if command == "capture-ghcr":
            sub.add_argument("--inspection", type=Path, required=True)
            sub.add_argument("--configuration-revision")
        if command == "normalize-docker-inspection":
            sub.add_argument("--image", required=True)
            sub.add_argument("--inspection", type=Path, required=True)
            sub.add_argument("--output", type=Path, required=True)
        if command == "capture-ghcr-operator":
            sub.add_argument("--bundle", type=Path, required=True)
            sub.add_argument("--source-sha", required=True)
            sub.add_argument("--evidence-directory", type=Path, required=True)
            sub.add_argument("--preparation-sha256", required=True)
        if command in ("capture-ghcr", "capture-ghcr-operator", "resolve-ghcr", "check-reader-floor-binding"):
            sub.add_argument("--version", required=True)
        if command in ("capture-ghcr", "resolve-ghcr", "check-reader-floor-binding"):
            sub.add_argument("--release-record", type=Path, required=True)
        if command in ("resolve-ghcr", "check-reader-floor-binding"):
            sub.add_argument("--source-sha", required=True)
        if command == "verify":
            sub.add_argument("--checksums-sha256", required=True)
        if command in ("capture", "capture-ghcr", "capture-ghcr-operator", "propose", "validate-pin", "check-reader-floor-binding"):
            sub.add_argument("--config", type=Path, required=True)
        if command in ("propose", "validate-pin"):
            for name in ("manifest", "record"):
                sub.add_argument("--" + name, type=Path, required=True)
        if command == "check-reader-floor-binding":
            sub.add_argument("--if-present", action="store_true", help="allow an absent binding for inert historical import only")
        if command == "validate-pin":
            sub.add_argument("--require-reader-floor-layout", action="store_true", help="require both named image owners, attested reader support and the matching ConfigMap binding")
            sub.add_argument("--require-canonical", action="store_true",
                             help="reject historical bootstrap intent before any deployment authentication")
            sub.add_argument("--require-ghcr", action="store_true",
                             help="require an attested GHCR release imported with an unchanged digest")
            sub.add_argument("--require-manual-reader", action="store_true",
                             help="require the attested manual editorial publication reader protocol")
        if command == "propose":
            sub.add_argument("--candidate", type=Path, required=True)
            sub.add_argument("--output-directory", type=Path, required=True)
            sub.add_argument("--digest", required=True)
            sub.add_argument("--current-config", type=Path)
    args = parser.parse_args()
    try:
        args.function(args)
    except (ValueError, KeyError, TypeError, OSError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, "Release validation failed: " + str(error) + "\n")


if __name__ == "__main__":
    main()
