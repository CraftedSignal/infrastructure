#!/usr/bin/env python3
"""Reject Terraform plans that delete, forget, or replace managed resources."""

import json
import sys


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
    if sys.argv[1:] == []:
        scope = 'production'
    elif sys.argv[1:] == ['--scope', 'shared']:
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

    print(f'{scope.capitalize()} plan safety check passed: no managed resources are deleted, forgotten, or replaced.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
