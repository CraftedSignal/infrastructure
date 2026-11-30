#!/usr/bin/env python3
"""Validate a committed production image pin and prepare deployment outputs."""
import argparse
import json
import os
from pathlib import Path
import re

IMAGE = 'europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/app'
VERSION = r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?'


def prepare(environment, version, pin):
    if environment != 'prod':
        raise ValueError('application deployments require the production environment')
    version = version.removeprefix('v')
    keys = {'schema_version', 'version', 'image', 'source_repository', 'source_sha'}
    if not isinstance(pin, dict) or set(pin) != keys or pin['schema_version'] != 1:
        raise ValueError('production requires the committed k8s/charts/craftedsignal/release-prod.json release manifest')
    if not re.fullmatch(VERSION, pin['version']):
        raise ValueError('production pin version is invalid')
    if pin['source_repository'] != 'CraftedSignal/platform' or not re.fullmatch(r'[0-9a-f]{40}', pin['source_sha']):
        raise ValueError('production pin source is invalid')
    prefix = IMAGE + '@'
    digest = pin['image'].removeprefix(prefix)
    if not pin['image'].startswith(prefix) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('production image must use the expected repository and a complete digest')
    if version and version != pin['version']:
        raise ValueError('manual production version must match the committed release pin; update it through a PR')
    return {'environment': environment, 'version': pin['version'], 'pinned_digest': digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--version', default='')
    parser.add_argument('--manifest', default='k8s/charts/craftedsignal/release-prod.json')
    args = parser.parse_args()
    try:
        path = Path(args.manifest)
        pin = json.loads(path.read_text())
        outputs = prepare(args.environment, args.version, pin)
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.exit(1, f'::error::{error}\n')
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        for key, value in outputs.items():
            stream.write(f'{key}={value}\n')


if __name__ == '__main__':
    main()
