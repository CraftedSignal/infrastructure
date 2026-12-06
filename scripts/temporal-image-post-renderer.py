#!/usr/bin/env python3
"""Render Temporal's pinned images in the digest-only form GKE accepts."""

import argparse
import hashlib
from pathlib import Path
import re
import sys


IMAGE_LINE = re.compile(
    r"""^([ \t]*image:[ \t]*)(["']?)([^ \t"'#\r\n]+)\2([ \t]*(?:#[^\r\n]*)?)(\r?)$""",
    re.MULTILINE,
)
PRIVATE_SERVER = "europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/temporal-server"
SUPPORTED_REPOSITORY = (
    r"(?:(?:docker\.io/)?temporalio/(?:server|admin-tools)|"
    + re.escape(PRIVATE_SERVER)
    + r"|gcr\.io/cloud-sql-connectors/cloud-sql-proxy|docker\.io/library/postgres"
    + r")"
)
TEMPORAL_IMAGE = re.compile(SUPPORTED_REPOSITORY + r"(?=[:@]|$)")
PINNED_IMAGE = re.compile(
    r"(" + SUPPORTED_REPOSITORY + r")"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@(sha256:[a-f0-9]{64})"
)


def render(manifest):
    def replace_image(match):
        prefix, quote, reference, suffix, carriage_return = match.groups()
        if not TEMPORAL_IMAGE.match(reference):
            return match.group(0)
        pinned = PINNED_IMAGE.fullmatch(reference)
        if pinned is None:
            raise ValueError("Managed images must carry an exact sha256 digest.")
        repository, digest = pinned.groups()
        if repository.startswith("temporalio/"):
            repository = "docker.io/" + repository
        return (
            f"{prefix}{quote}{repository}@{digest}"
            f"{quote}{suffix}{carriage_return}"
        )

    return IMAGE_LINE.sub(replace_image, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    if args.expected_sha256:
        actual = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        if actual != args.expected_sha256:
            parser.error("post-renderer differs from the Terraform plan")
    try:
        result = render(sys.stdin.read())
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
