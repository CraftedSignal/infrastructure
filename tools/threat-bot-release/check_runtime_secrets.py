#!/usr/bin/env python3
"""Operator-only, read-only presence checks before a Recreate rollout.

Never prints Secret values or subprocess diagnostics. No CI Secrets permission
is implied: run with an already-authorized operator identity and explicit context.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


EXTRACT_REFS = r'''
require "yaml"
require "json"
deployment = YAML.safe_load(File.read(ARGV.fetch(0)))
raise "expected Deployment" unless deployment.fetch("kind") == "Deployment"
pod = deployment.fetch("spec").fetch("template").fetch("spec")
refs = (pod.fetch("initContainers", []) + pod.fetch("containers")).flat_map do |container|
  container.fetch("env", []).map do |env|
    ref = env.fetch("valueFrom", {})["secretKeyRef"]
    {"env" => env.fetch("name"), "ref" => ref} if ref
  end.compact
end
puts JSON.generate({"namespace" => deployment.fetch("metadata").fetch("namespace"), "refs" => refs})
'''
DNS_NAME = re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
SECRET_KEY = re.compile(r'[A-Za-z0-9._-]{1,253}\Z')
ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')


def requirements(manifest):
    result = subprocess.run(['ruby', '-ryaml', '-rjson', '-e', EXTRACT_REFS, str(manifest)],
                            capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
    if result.returncode:
        raise ValueError('Cannot read Deployment runtime Secret references')
    try:
        extracted = json.loads(result.stdout)
        namespace = extracted['namespace']
        if not isinstance(namespace, str) or not DNS_NAME.fullmatch(namespace):
            raise ValueError
        required = []
        for item in extracted['refs']:
            ref = item['ref']
            optional = ref.get('optional', False)
            if type(optional) is not bool:
                raise ValueError
            if optional:
                continue
            name, key, env = ref['name'], ref['key'], item['env']
            if (not isinstance(name, str) or not DNS_NAME.fullmatch(name) or
                    not isinstance(key, str) or not SECRET_KEY.fullmatch(key) or
                    not isinstance(env, str) or not ENV_NAME.fullmatch(env)):
                raise ValueError
            required.append((name, key, env))
        if not required:
            raise ValueError
        return namespace, required
    except (KeyError, TypeError, ValueError):
        raise ValueError('Invalid or empty required runtime Secret references') from None


def check(manifest, context):
    if not isinstance(context, str) or not context.strip():
        raise ValueError("A nonempty explicit Kubernetes context is required")
    namespace, required = requirements(manifest)
    missing = []
    for name, key, env in required:
        # index tests the nonempty base64 data entry on the client and emits only
        # a constant marker. Never decode, print or place Secret data in argv.
        template = '{{if index .data ' + json.dumps(key) + '}}present{{end}}'
        result = subprocess.run(['kubectl', '--context=' + context, '--namespace=' + namespace,
                                 'get', 'secret', name, '--request-timeout=15s', '-o=go-template=' + template],
                                capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        if result.returncode or result.stdout != b'present':
            missing.append(f'{env} ({namespace}/{name}:{key})')
    if missing:
        raise ValueError('Missing or unreadable required runtime Secret keys: ' + ', '.join(missing))
    return len(required)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=Path('k8s/threat-bot/deployment.yaml'))
    parser.add_argument('--context', required=True, help='Explicit reviewed Kubernetes context')
    args = parser.parse_args()
    try:
        count = check(args.manifest, args.context)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError):
        print('Runtime Secret preflight could not execute a required read-only check', file=sys.stderr)
        return 1
    print(f'{count} required runtime secret keys verified; no values disclosed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
