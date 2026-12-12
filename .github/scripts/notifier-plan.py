#!/usr/bin/env python3
"""Fail-closed notifier saved-plan policy. Never prints plan values."""
import argparse
import copy
import json
from pathlib import Path
import sys

RELEASE = json.loads((Path(__file__).resolve().parents[1] / 'releases/notifier-8e5ce59.json').read_text())
ADDRESS = 'module.feed_notifier.google_cloud_run_v2_service.notifier'
OLD = RELEASE['image'] + '@' + RELEASE['previous_digest']
NEW = RELEASE['image'] + '@' + RELEASE['digest']
# Google Cloud Run output-only fields invalidated by an image update. Only
# unknown values at these top-level paths may differ, never known values or
# configurable template/traffic/identity fields. No wildcard or recursive mask.
COMPUTED = frozenset(('conditions', 'etag', 'generation', 'last_modifier',
                      'latest_created_revision', 'latest_ready_revision',
                      'observed_generation', 'reconciling', 'terminal_condition',
                      'traffic_statuses', 'update_time'))


def require(condition):
    if not condition:
        raise ValueError('notifier plan policy rejected')


def unknown(value):
    if type(value) is bool: return value
    if isinstance(value, dict): return any(unknown(v) for v in value.values())
    if isinstance(value, list): return any(unknown(v) for v in value)
    raise ValueError('malformed unknown mask')


def image(value):
    require(isinstance(value, dict))
    template = value.get('template')
    require(isinstance(template, list) and len(template) == 1 and isinstance(template[0], dict))
    containers = template[0].get('containers')
    require(isinstance(containers, list) and len(containers) == 1 and isinstance(containers[0], dict))
    result = containers[0].get('image')
    require(isinstance(result, str) and result)
    return result


def noop(change):
    require(change.get('actions') == ['no-op'] and 'before' in change and 'after' in change)
    require(change['before'] == change['after'] and not unknown(change.get('after_unknown', {})))
    require(not change.get('replace_paths'))


def notifier_change(resource, narrow):
    require(resource.get('mode') == 'managed' and resource.get('type') == 'google_cloud_run_v2_service')
    require(resource.get('provider_name') == 'registry.terraform.io/hashicorp/google')
    change = resource['change']
    before, after = change.get('before'), change.get('after')
    old, new = image(before), image(after)
    mask = change.get('after_unknown', {})
    require(isinstance(mask, dict))
    # Full deployments cannot hide an image becoming unknown or malformed.
    require(not unknown({k: v for k, v in mask.items() if k not in COMPUTED}))
    if old == new:
        require(not narrow)
        if change.get('actions') == ['no-op']: noop(change)
        return False
    require(old == OLD and new == NEW and change.get('actions') == ['update'])
    require(not change.get('replace_paths') and not resource.get('previous_address'))
    if narrow:
        for field, expected in (('name', 'feed-notifier-prod'), ('project', 'craftedsignal-prod'), ('location', 'europe-west1')):
            require(before.get(field) == after.get(field) == expected)
        left, right = copy.deepcopy(before), copy.deepcopy(after)
        right['template'][0]['containers'][0]['image'] = OLD
        for key, value in mask.items():
            if unknown(value):
                require(key in COMPUTED and value is True and key in left and right.get(key) is None)
                left.pop(key)
                right.pop(key, None)
        require(left == right)
    return True


def check(plan, scope):
    require(isinstance(plan, dict) and plan.get('format_version') in ('1.0', '1.1', '1.2'))
    require(plan.get('complete') is True and plan.get('errored') is False and type(plan.get('applyable')) is bool)
    if scope == 'notifier': require(plan['applyable'] is True)
    require(not plan.get('deferred_changes'))
    resources = plan.get('resource_changes')
    require(isinstance(resources, list))
    seen, required = set(), False
    for resource in resources:
        require(isinstance(resource, dict) and isinstance(resource.get('address'), str))
        address = resource['address']
        require(address not in seen)
        seen.add(address)
        change = resource.get('change')
        require(isinstance(change, dict))
        if address == ADDRESS:
            required = notifier_change(resource, scope == 'notifier')
        elif scope == 'notifier':
            if resource.get('mode') == 'data':
                require(change.get('actions') in (['read'], ['no-op']))
            else:
                require(resource.get('mode') == 'managed' and not resource.get('previous_address'))
                noop(change)
    require(ADDRESS in seen)
    if scope == 'notifier':
        require(required and not plan.get('resource_drift'))
        outputs = plan.get('output_changes')
        require(isinstance(outputs, dict))
        for change in outputs.values():
            require(isinstance(change, dict))
            noop(change)
    return required


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--scope', choices=('full', 'notifier'), required=True)
    args = parser.parse_args()
    try:
        result = check(json.load(sys.stdin, object_pairs_hook=unique), args.scope)
    except (ValueError, KeyError, TypeError, IndexError):
        print('Notifier plan policy rejected; inspect the saved plan privately.', file=sys.stderr)
        return 1
    print('required=' + str(result).lower())
    return 0

if __name__ == '__main__': sys.exit(main())
