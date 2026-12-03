#!/usr/bin/env python3
"""Reject Terraform plans that delete, forget, or replace managed resources."""

import json
import copy
import hashlib
import hmac
import os
import re
import subprocess
import sys
import time
from pathlib import Path


DESTRUCTIVE_ACTIONS = {'delete', 'forget'}
VALID_ACTION_SEQUENCES = {
    ('no-op',), ('create',), ('read',), ('update',), ('delete',), ('forget',),
    ('delete', 'create'), ('create', 'delete'),
}


def destructive_changes(plan):
    if not isinstance(plan, dict) or not isinstance(plan.get('resource_changes'), list):
        raise ValueError('plan JSON does not contain a resource_changes list')

    changes = []
    for resource in plan['resource_changes']:
        if not isinstance(resource, dict):
            raise ValueError('plan JSON contains a malformed resource change')
        address = resource.get('address')
        mode = resource.get('mode')
        change = resource.get('change')
        actions = change.get('actions') if isinstance(change, dict) else None
        if (
            not isinstance(address, str)
            or not isinstance(mode, str)
            or mode not in {'managed', 'data'}
            or not isinstance(actions, list)
            or not actions
        ):
            raise ValueError('plan JSON contains a resource change with missing fields')
        if not all(isinstance(action, str) for action in actions):
            raise ValueError('plan JSON contains an invalid resource action')
        if tuple(actions) not in VALID_ACTION_SEQUENCES:
            raise ValueError('plan JSON contains an unknown action sequence')
        if mode == 'managed' and DESTRUCTIVE_ACTIONS.intersection(actions):
            changes.append((address, actions))
    return changes


def main():
    args = sys.argv[1:]
    approval_file = None
    if len(args) == 2 and args[0] == '--write-approval':
        approval_file = args[1]
        args = []
    require_approval = '--require-approval' in args
    if require_approval:
        args.remove('--require-approval')
    if args == []:
        scope = 'production'
    elif args == ['--scope', 'shared']:
        scope = 'shared'
    else:
        print('Unable to verify Terraform plan safely.', file=sys.stderr)
        return 2
    try:
        plan = json.load(sys.stdin)
        blocked = destructive_changes(plan)
    except (json.JSONDecodeError, ValueError):
        print(f'Unable to verify {scope} Terraform plan safely.', file=sys.stderr)
        return 2

    if blocked:
        print(f'{scope.capitalize()} plan safety check failed: managed resources cannot delete, forget, or replace resources.')
        print('Use a reviewed infrastructure change to update this safety policy before intentional destruction.')
        return 1

    if approval_file is not None:
        try:
            commit = subprocess.check_output(
                ['git', '-C', str(Path(__file__).resolve().parents[2]), 'rev-parse', '--verify', 'HEAD'],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
            if not re.fullmatch(r'[0-9a-f]{40}', commit):
                raise ValueError('invalid commit')
            fd = os.open(approval_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as output:
                output.write(f'{commit}:{int(time.time()) + 3600}:{plan_digest(plan)}')
        except (OSError, ValueError, subprocess.SubprocessError):
            print('Unable to write the private approval file safely.', file=sys.stderr)
            return 2
        print('Private plan approval file created.')
        return 0

    if require_approval:
        approved = os.environ.get('APPROVED_TERRAFORM_PLAN_SHA256', '')
        parts = approved.split(':')
        now = int(time.time())
        valid = (len(parts) == 3 and re.fullmatch(r'[0-9a-f]{40}', parts[0])
                 and hmac.compare_digest(parts[0], os.environ.get('GITHUB_SHA', ''))
                 and re.fullmatch(r'[0-9]{10}', parts[1]) and now < int(parts[1]) <= now + 3600
                 and re.fullmatch(r'[0-9a-f]{64}', parts[2])
                 and hmac.compare_digest(parts[2], plan_digest(plan)))
        if not valid:
            print(f'{scope.capitalize()} plan does not match the privately approved plan.', file=sys.stderr)
            return 1

    print(f'{scope.capitalize()} plan safety check passed: no managed resources are deleted, forgotten, or replaced.')
    return 0


def plan_digest(plan):
    # Each independently generated plan has a new timestamp. Terraform emits
    # relevant_attributes as an unordered collection and can reorder it between
    # identical plans. Canonicalize only that outer collection; preserve every
    # entry, duplicates, nested path order, and all other fields and values.
    canonical = copy.deepcopy({key: value for key, value in plan.items() if key != 'timestamp'})
    # Firestore's output-only etag and rolling earliest recovery timestamp can
    # change between otherwise equivalent plans. Ignore them only for
    # databases with no planned change, and only in the
    # Terraform resource-value locations, never in configuration or other types.
    databases = {r.get('address') for r in canonical.get('resource_changes', [])
                 if isinstance(r, dict) and r.get('type') == 'google_firestore_database'
                 and r.get('mode') == 'managed' and r.get('change', {}).get('actions') == ['no-op']}
    databases.discard(None)

    def clean_module(module):
        if not isinstance(module, dict):
            return
        for resource in module.get('resources', []):
            if isinstance(resource, dict) and resource.get('type') == 'google_firestore_database' and resource.get('address') in databases:
                values = resource.get('values')
                if isinstance(values, dict):
                    for field in ('etag', 'earliest_version_time'):
                        values.pop(field, None)
        for child in module.get('child_modules', []):
            clean_module(child)

    for section in ('planned_values', 'prior_state'):
        value = canonical.get(section, {})
        if section == 'prior_state' and isinstance(value, dict):
            value = value.get('values', {})
        if isinstance(value, dict):
            clean_module(value.get('root_module'))
    for section in ('resource_changes', 'resource_drift'):
        for resource in canonical.get(section, []):
            if isinstance(resource, dict) and resource.get('type') == 'google_firestore_database' and resource.get('address') in databases:
                change = resource.get('change', {})
                for side in ('before', 'after'):
                    if isinstance(change.get(side), dict):
                        for field in ('etag', 'earliest_version_time'):
                            change[side].pop(field, None)
    if isinstance(canonical.get('relevant_attributes'), list):
        canonical['relevant_attributes'] = sorted(
            canonical['relevant_attributes'],
            key=lambda value: json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False),
        )
    encoded = json.dumps(canonical, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


if __name__ == '__main__':
    sys.exit(main())
