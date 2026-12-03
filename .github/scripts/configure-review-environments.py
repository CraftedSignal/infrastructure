#!/usr/bin/env python3
"""Prepare Terraform review environments after publication; never enable execution.

GitHub does not document the administrator-bypass REST field; require explicit
false readback and do not enable execution if GitHub ignores the field.
"""
import argparse
import json
import subprocess
import sys
from urllib.parse import quote

REPO_ID = 1477651392
OWNER_ID = 217312886
REPO = 'CraftedSignal/infrastructure'
NAMES = ('terraform-review-shared', 'terraform-review-prod')
POLICY = {'protected_branches': True, 'custom_branch_policies': False}
FLAG = 'PUBLIC_INFRA_EXECUTION_ENABLED'


def gh_api(path, method='GET', data=None):
    endpoint = path if path.startswith('orgs/') else f'repositories/{REPO_ID}' + ('' if path == 'repository' else '/' + path)
    cmd = ['gh', 'api', '--hostname', 'github.com', '-H', 'X-GitHub-Api-Version: 2026-03-10', '--method', method, endpoint]
    result = subprocess.run(cmd + (['--input', '-'] if data is not None else []),
                            input=json.dumps(data) if data is not None else None,
                            text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(f'GitHub API request failed: {method} {path}')
    try:
        return json.loads(result.stdout) if result.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        raise RuntimeError('GitHub API returned invalid JSON') from exc


def pages(api, path, key=None):
    all_items = []
    total = None
    for number in range(1, 101):
        page = api(f'{path}?per_page=100&page={number}')
        if key is not None:
            if not isinstance(page, dict) or type(page.get('total_count')) is not int:
                raise RuntimeError('GitHub inventory count missing')
            if total is None:
                total = page['total_count']
            if total != page['total_count']:
                raise RuntimeError('GitHub inventory changed during inspection')
            page = page.get(key)
        if not isinstance(page, list):
            raise RuntimeError('GitHub inventory invalid')
        all_items.extend(page)
        if len(page) < 100:
            break
    else:
        raise RuntimeError('GitHub inventory exceeds safety limit')
    if total is not None and total != len(all_items):
        raise RuntimeError('GitHub inventory incomplete')
    return all_items


def guard(api):
    repo = api('repository')
    if (not isinstance(repo, dict) or type(repo.get('id')) is not int or repo['id'] != REPO_ID
            or repo.get('full_name') != REPO or not isinstance(repo.get('owner'), dict)
            or repo['owner'].get('id') != OWNER_ID
            or repo.get('private') is not False or repo.get('default_branch') != 'main'):
        raise RuntimeError('Public repository identity, owner or default branch does not match')
    if api('branches/main').get('protected') is not True:
        raise RuntimeError('main must already be protected')
    flags = [v for v in pages(api, 'actions/variables', 'variables') if v.get('name') == FLAG]
    if len(flags) > 1 or (flags and (not isinstance(flags[0].get('value'), str)
                                    or flags[0]['value'].lower() != 'false')):
        raise RuntimeError('Public infrastructure execution must remain explicitly false or unset')
    return bool(flags)


def reviewer_ids(api):
    members = pages(api, 'orgs/CraftedSignal/teams/engineering/members')
    if not 2 <= len(members) <= 6:
        raise RuntimeError('Engineering must have between two and six explicit users')
    result = []
    for member in members:
        if (not isinstance(member, dict) or member.get('type') != 'User'
                or type(member.get('id')) is not int or member['id'] <= 0
                or not isinstance(member.get('login'), str) or not member['login']):
            raise RuntimeError('Engineering contains an invalid user')
        permission = api('collaborators/' + quote(member['login'], safe='') + '/permission')
        if (permission.get('permission') not in ('read', 'pull', 'triage', 'write', 'push', 'maintain', 'admin')
                or permission.get('user', {}).get('id') != member['id']
                or permission.get('user', {}).get('login', '').lower() != member['login'].lower()):
            raise RuntimeError('Engineering user lacks verified repository access')
        result.append(member['id'])
    if len(set(result)) != len(result):
        raise RuntimeError('Engineering reviewer IDs must be unique')
    return sorted(result)


def validate_environment(env, name, reviewers):
    if (not isinstance(env, dict) or env.get('name') != name
            or env.get('deployment_branch_policy') != POLICY or env.get('can_admins_bypass') is not False):
        raise RuntimeError('Unexpected review environment name or branch policy')
    rules = env.get('protection_rules')
    if not isinstance(rules, list):
        raise RuntimeError('Review environment protection rules missing')
    types = [rule.get('type') for rule in rules if isinstance(rule, dict)]
    if len(types) != len(rules) or types.count('required_reviewers') != 1 or types.count('branch_policy') > 1 or set(types) - {'required_reviewers', 'branch_policy'}:
        raise RuntimeError('Unexpected review environment protection rules')
    review = next(r for r in rules if r['type'] == 'required_reviewers')
    entries = review.get('reviewers')
    if (review.get('prevent_self_review') is not True or not isinstance(entries, list)
            or any(not isinstance(r, dict) or r.get('type') != 'User' or not isinstance(r.get('reviewer'), dict)
                   or type(r['reviewer'].get('id')) is not int for r in entries)
            or sorted(r['reviewer']['id'] for r in entries) != reviewers):
        raise RuntimeError('Unexpected review environment reviewers or self-review rule')


def configure(api, apply=True):
    flag_present = guard(api)
    reviewers = reviewer_ids(api)
    inventory = pages(api, 'environments', 'environments')
    existing = {}
    for env in inventory:
        if not isinstance(env, dict) or not isinstance(env.get('name'), str):
            raise RuntimeError('Environment inventory invalid')
        for name in NAMES:
            if env['name'].lower() == name.lower():
                if name in existing or env['name'] != name:
                    raise RuntimeError('Ambiguous review environment name')
                existing[name] = True
    # Inspect both environments before creating either; never overwrite existing policy.
    for name in existing:
        validate_environment(api('environments/' + name), name, reviewers)
    if not apply:
        return ([] if flag_present else [FLAG]) + [name for name in NAMES if name not in existing]
    # Pin a repository-level false value so an organization variable cannot
    # make execution available while environment protections are being created.
    if not guard(api):
        api('actions/variables', 'POST', {'name': FLAG, 'value': 'false'})
    if not guard(api):
        raise RuntimeError('Could not verify the disabled execution flag')
    payload = {'wait_timer': 0, 'prevent_self_review': True, 'can_admins_bypass': False,
               'reviewers': [{'type': 'User', 'id': ident} for ident in reviewers],
               'deployment_branch_policy': dict(POLICY)}
    for name in NAMES:
        if name not in existing:
            guard(api)
            # Refuse if another actor created it after inventory; never overwrite.
            current = pages(api, 'environments', 'environments')
            if any(e.get('name', '').lower() == name.lower() for e in current):
                raise RuntimeError('Review environment appeared concurrently; re-run preflight')
            api('environments/' + name, 'PUT', payload)
        validate_environment(api('environments/' + name), name, reviewers)
    guard(api)
    if reviewer_ids(api) != reviewers:
        raise RuntimeError('Reviewer membership changed during setup')
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='create missing environments after all safety checks')
    args = parser.parse_args()
    try:
        missing = configure(gh_api, apply=args.apply)
        if missing:
            print('Preflight passed; missing environments:', ', '.join(missing))
        else:
            print('Review environment policy verified, including disabled administrator bypass.')
    except (RuntimeError, ValueError, TypeError, KeyError) as exc:
        print(f'Review environment setup failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
