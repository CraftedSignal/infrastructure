#!/usr/bin/env python3
"""Audit/apply reviewed GitHub controls without changing visibility or enabling paid products.

Default command is read-only. Requires gh authenticated as a repository admin.
Public controls deliberately refuse a private repository and require passing CI on main.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote

POLICY = Path(__file__).resolve().parents[1] / 'repository-security.json'
REPOSITORY = 'CraftedSignal/infrastructure'
REPOSITORY_ID = 1477651392
OWNER_ID = 217312886
ALLOWED_NAMES = {'CraftedSignal/infrastructure', 'CraftedSignal/infrastructure-rebuild-20261130'}


def load_policy():
    return json.loads(POLICY.read_text())


def matches(actual, expected):
    """Compare managed keys while retaining unrelated GitHub settings."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and matches(actual[key], value)
                                                for key, value in expected.items())
    if isinstance(expected, list):
        return (isinstance(actual, list) and len(actual) == len(expected)
                and all(any(matches(item, wanted) for item in actual) for wanted in expected))
    return type(actual) is type(expected) and actual == expected


def trusted_repository_name(metadata):
    if (not isinstance(metadata, dict) or type(metadata.get('id')) is not int
            or metadata['id'] != REPOSITORY_ID
            or not isinstance(metadata.get('owner'), dict)
            or type(metadata['owner'].get('id')) is not int
            or metadata['owner']['id'] != OWNER_ID
            or metadata.get('full_name') not in ALLOWED_NAMES):
        raise RuntimeError('Replacement repository identity or owner does not match')
    return metadata['full_name']


def resolve_repository():
    result = subprocess.run(['gh', 'api', f'repositories/{REPOSITORY_ID}'],
                            text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError('Could not resolve replacement repository identity')
    return trusted_repository_name(json.loads(result.stdout))


def gh_api(endpoint, method='GET', data=None):
    global REPOSITORY
    REPOSITORY = resolve_repository()
    command = ['gh', 'api', '-H', 'X-GitHub-Api-Version: 2026-03-10',
               endpoint if endpoint.startswith('orgs/') else f'repositories/{REPOSITORY_ID}{endpoint}', '--method', method]
    if data is not None:
        command += ['--input', '-']
    result = subprocess.run(command, input=None if data is None else json.dumps(data),
                            text=True, capture_output=True, check=False)
    if result.returncode:
        # These endpoints contain policy only; never fetch or print secret values.
        raise RuntimeError(f'{method} {endpoint or "/"}: {result.stderr.strip()}')
    return json.loads(result.stdout) if result.stdout.strip() else {}


def baseline_endpoints(policy, private):
    repository_policy = dict(policy['repository'])
    if not private:
        # Public repositories can always be forked. This private-only field
        # must not imply otherwise or make the public audit permanently fail.
        repository_policy.pop('allow_forking', None)
    endpoints = [('', 'repository'), ('/actions/permissions', 'actions'),
                 ('/actions/permissions/selected-actions', 'selected_actions'),
                 ('/actions/permissions/workflow', 'workflow')]
    endpoints.append(('/actions/permissions/fork-pr-workflows-private-repos', 'private_forks')
                     if private else ('/actions/permissions/fork-pr-contributor-approval', 'public_forks'))
    return [(endpoint, repository_policy if key == 'repository' else policy[key])
            for endpoint, key in endpoints]


def apply_baseline(api, policy):
    repository = api('')
    for endpoint, expected in baseline_endpoints(policy, repository['private']):
        actual = repository if endpoint == '' else api(endpoint)
        if matches(actual, expected):
            continue
        # GitHub rejects even resubmitting allow_forking=false when the org
        # forbids private forking. PATCH only repository fields that drifted.
        payload = {key: value for key, value in expected.items()
                   if not matches(actual.get(key), value)} if endpoint == '' else expected
        api(endpoint, 'PATCH' if endpoint == '' else 'PUT', payload)
    if api('')['private'] != repository['private']:
        raise RuntimeError('Repository visibility changed concurrently; investigate before continuing')


def require_main_check(api, policy):
    repository = api('')
    if repository['private']:
        raise RuntimeError('Public controls refuse a private repository; no visibility change or paid enablement is performed')
    branch = quote(repository['default_branch'], safe='')
    sha = api(f'/commits/{branch}')['sha']
    checks = api(f'/commits/{sha}/check-runs?filter=latest&per_page=100')['check_runs']
    required = next(rule['parameters']['required_status_checks'] for rule in policy['public_ruleset']['rules']
                    if rule['type'] == 'required_status_checks')
    for requirement in required:
        valid = [check for check in checks if check['name'] == requirement['context']
                 and check['head_sha'] == sha and check.get('app', {}).get('id') == requirement['integration_id']
                 and check['status'] == 'completed' and check['conclusion'] == 'success']
        if not valid:
            raise RuntimeError(f'Successful required GitHub Actions check missing on current main: {requirement["context"]}')
    return branch, sha


def apply_public_controls(api, policy):
    branch, sha = require_main_check(api, policy)
    install_public_controls(api, policy, branch, sha)


def apply_staged_public_controls(api, policy):
    """Install blocking rules immediately after publication, before CI succeeds."""
    repository = api('')
    if repository.get('private') is not False:
        raise RuntimeError('Staged public controls refuse a private or unknown-visibility repository')
    if repository.get('default_branch') != 'main':
        raise RuntimeError('Staged public controls require main as the default branch')
    branch = 'main'
    sha = api('/commits/main')['sha']
    if not isinstance(sha, str) or not sha:
        raise RuntimeError('Could not identify the current main commit')
    install_public_controls(api, policy, branch, sha)


def install_public_controls(api, policy, branch, sha):
    rulesets = api('/rulesets?per_page=100')
    owned = [rule for rule in rulesets if rule['name'] == policy['public_ruleset']['name']
             and rule.get('source_type') == 'Repository' and rule.get('source') == REPOSITORY]
    if len(owned) > 1:
        raise RuntimeError('Multiple managed rulesets found; resolve manually')
    if api(f'/commits/{branch}')['sha'] != sha:
        raise RuntimeError('Default branch changed during preflight; retry after CI completes')
    if api('').get('private') is not False:
        raise RuntimeError('Repository is no longer public; refusing public controls')
    # Create/update only our named ruleset. Other repository and org rules remain intact.
    if owned:
        api(f'/rulesets/{owned[0]["id"]}', 'PUT', policy['public_ruleset'])
    else:
        api('/rulesets', 'POST', policy['public_ruleset'])
    api('/actions/permissions/fork-pr-contributor-approval', 'PUT', policy['public_forks'])
    api('', 'PATCH', {'security_and_analysis': policy['public_security']})
    api('/private-vulnerability-reporting', 'PUT', {})


def audit(api, policy, public=False):
    repository = api('')
    report = {'repository': REPOSITORY, 'private': repository['private'], 'checks': []}
    checks = baseline_endpoints(policy, repository['private'])
    if public:
        checks += [('/private-vulnerability-reporting', {'enabled': True})]
    for endpoint, expected in checks:
        try:
            actual = repository if endpoint == '' else api(endpoint)
            report['checks'].append({'control': endpoint or 'repository', 'ok': matches(actual, expected)})
        except RuntimeError as error:
            report['checks'].append({'control': endpoint, 'ok': False, 'unavailable': str(error)})
    if public:
        report['checks'].append({'control': 'public-secret-scanning',
                                 'ok': matches(repository.get('security_and_analysis'), policy['public_security'])})
        try:
            rules = api('/rulesets?per_page=100')
            owned = [rule for rule in rules if rule['name'] == policy['public_ruleset']['name']
                     and rule.get('source_type') == 'Repository' and rule.get('source') == REPOSITORY]
            valid = len(owned) == 1 and matches(api(f'/rulesets/{owned[0]["id"]}'), policy['public_ruleset'])
            report['checks'].append({'control': 'public-main-ruleset', 'ok': valid})
        except RuntimeError as error:
            report['checks'].append({'control': 'public-main-ruleset', 'ok': False, 'unavailable': str(error)})
    report['ok'] = all(check['ok'] for check in report['checks'])
    return report



def publication_github_audit(api, expected_private=True, allow_known_stuck_run=False):
    """Read-only freeze evidence; never claim cloud/app migration is verified."""
    if type(expected_private) is not bool or type(allow_known_stuck_run) is not bool:
        raise ValueError('Expected visibility must be explicitly private or public')
    repository = api('')
    visibility = repository.get('private')
    report = {'repository': REPOSITORY, 'private': visibility if type(visibility) is bool else None,
              'scope': 'Point-in-time GitHub checks only: GitHub-managed Dependabot jobs can start after this audit; recheck immediately before and after visibility changes. Credential metadata is not a reviewable inventory and does not establish that grants or values are safe; independently review credentials, cloud federation and app scope',
              'checks': [{'control': 'still-private' if expected_private else 'now-public',
                          'ok': visibility is expected_private}]}

    def check(name, operation):
        try:
            report['checks'].append({'control': name, 'ok': bool(operation())})
        except (RuntimeError, KeyError, TypeError):
            report['checks'].append({'control': name, 'ok': False, 'unavailable': 'GitHub response or inventory unavailable'})

    def frozen():
        page = api('/actions/workflows?per_page=100')
        workflows = page['workflows']
        if (type(page['total_count']) is not int or not isinstance(workflows, list) or
                page['total_count'] != len(workflows) or page['total_count'] <= 0):
            raise RuntimeError('Workflow inventory is incomplete or invalid')
        if any(not isinstance(workflow, dict) or not isinstance(workflow.get('path'), str) or
               not workflow['path'] or not isinstance(workflow.get('state'), str) for workflow in workflows):
            raise RuntimeError('Workflow inventory contains invalid definitions')
        paths = {workflow['path'] for workflow in workflows}
        if len(paths) != len(workflows):
            raise RuntimeError('Workflow inventory contains duplicate definitions')
        required = {'.github/workflows/' + name + '.yml' for name in
                    ('deploy-app', 'deploy-infra', 'deploy-threat-bot', 'claude-security-review')}
        # These two GitHub-generated jobs cannot be disabled with the Actions
        # workflow API and are not repository workflow definitions. They may
        # still start; the run and credential checks remain mandatory and are
        # repeated after the other checks. Unknown dynamic paths fail closed.
        generated = {'dynamic/dependabot/dependabot-updates', 'dynamic/dependabot/update-graph'}
        disabled = {'disabled_manually', 'disabled_inactivity', 'disabled_fork'}
        return required <= paths and all(
            (workflow['state'] in disabled or
             workflow['path'] in generated and workflow['state'] == 'active')
            for workflow in workflows)

    def zero_count(endpoint, result_field):
        page = api(endpoint)
        count = page['total_count']
        results = page[result_field]
        return type(count) is int and count == 0 and isinstance(results, list) and not results

    def no_runs():
        page = api('/actions/runs?per_page=1')
        count, runs = page['total_count'], page['workflow_runs']
        if type(count) is not int or not isinstance(runs, list):
            return False
        if count == 0:
            return not runs
        if not allow_known_stuck_run or count != 1 or len(runs) != 1 or not isinstance(runs[0], dict):
            return False
        run = runs[0]
        if (type(run.get('id')) is not int or run['id'] != 46638290725 or
                run.get('status') != 'queued' or run.get('event') != 'workflow_dispatch' or
                run.get('head_sha') != '3e2d2fe143587f107ab26f092bf5eca30c8e272a'):
            return False
        if not zero_count('/actions/runs/46638290725/jobs?per_page=1', 'jobs'):
            return False
        report['accepted_risks'] = ['Run 46638290725 remains queued with zero jobs and may start later; its pre-authentication output and captured credentials are not contained by this audit.']
        return True

    def valid_secret_inventory(page):
        count = page['total_count']
        secrets = page['secrets']
        if (type(count) is not int or count < 0 or not isinstance(secrets, list) or
                count != len(secrets) or any(not isinstance(item, dict) or
                not isinstance(item.get('name'), str) or not item['name'] for item in secrets)):
            raise RuntimeError('Secret inventory is incomplete or invalid')
        if len({item['name'] for item in secrets}) != count:
            raise RuntimeError('Secret inventory has duplicate names')
        return secrets

    def environment_credential_inventory():
        page = api('/environments?per_page=100')
        if (type(page['total_count']) is not int or not isinstance(page['environments'], list) or
                page['total_count'] < 0 or page['total_count'] != len(page['environments'])):
            raise RuntimeError('Environment inventory is incomplete or invalid')
        for environment in page['environments']:
            valid_secret_inventory(api('/environments/' + quote(environment['name'], safe='') + '/secrets?per_page=100'))
        return True

    def organization_credential_inventory(service):
        endpoint = 'orgs/CraftedSignal/' + service + '/secrets'
        page = api(endpoint + '?per_page=100')
        for secret in valid_secret_inventory(page):
            if secret['visibility'] in ('all', 'private'):
                continue
            if secret['visibility'] != 'selected':
                raise RuntimeError('Organization secret visibility is unknown')
            selected = api(endpoint + '/' + quote(secret['name'], safe='') + '/repositories?per_page=100')
            if (type(selected['total_count']) is not int or selected['total_count'] != len(selected['repositories']) or
                    selected['total_count'] < 0):
                raise RuntimeError('Selected secret repository inventory is incomplete or invalid')
            if any(not isinstance(item, dict) or type(item.get('id')) is not int
                   for item in selected['repositories']):
                raise RuntimeError('Invalid selected secret repository inventory')
        return True

    check('privileged-workflows-frozen', frozen)
    # The exception is explicit and narrowly identifies the one stuck run.
    # It does not claim that the old run is drained or unable to execute.
    check('run-inventory-clear-or-explicitly-excepted' if allow_known_stuck_run else 'all-runs-drained-and-historical-records-removed', no_runs)
    check('all-artifacts-removed', lambda: zero_count('/actions/artifacts?per_page=1', 'artifacts'))
    check('repository-credential-metadata-complete', lambda: valid_secret_inventory(api('/actions/secrets?per_page=100')) is not None)
    check('dependabot-credential-metadata-complete', lambda: valid_secret_inventory(api('/dependabot/secrets?per_page=100')) is not None)
    check('environment-credential-metadata-complete', environment_credential_inventory)
    check('organization-credential-metadata-complete', lambda: organization_credential_inventory('actions'))
    # Inventory Dependabot's separate organization-secret access as well.
    # Missing org permission or a truncated selected-repository list blocks publication.
    check('organization-dependabot-credential-metadata-complete', lambda: organization_credential_inventory('dependabot'))
    # No API snapshot prevents a newly scheduled GitHub-managed job, but a
    # second observation catches runs or workflow changes during this audit.
    check('repository-workflows-still-frozen', frozen)
    check('run-inventory-still-clear-or-excepted' if allow_known_stuck_run else 'runs-still-drained', no_runs)
    def visibility_unchanged():
        current = api('')
        return current['private'] is expected_private and current['id'] == repository['id']
    check('visibility-and-identity-unchanged', visibility_unchanged)
    report['ok'] = all(item['ok'] for item in report['checks'])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='audit',
                        choices=['audit', 'apply-baseline', 'apply-public-controls', 'apply-staged-public-controls', 'publication-github-audit', 'post-publication-github-audit'])
    parser.add_argument('--public', action='store_true', help='Audit staged public-only controls too')
    parser.add_argument('--allow-known-stuck-run', action='store_true', help='Accept the specific queued zero-job run as an explicit publication risk')
    args = parser.parse_args()
    if args.allow_known_stuck_run and args.command not in ('publication-github-audit', 'post-publication-github-audit'):
        parser.error('--allow-known-stuck-run applies only to publication audits')
    try:
        policy = load_policy()
        if args.command == 'apply-baseline':
            apply_baseline(gh_api, policy)
        elif args.command == 'apply-public-controls':
            apply_public_controls(gh_api, policy)
        elif args.command == 'apply-staged-public-controls':
            apply_staged_public_controls(gh_api, policy)
        report = (publication_github_audit(gh_api, expected_private=args.command == 'publication-github-audit', allow_known_stuck_run=args.allow_known_stuck_run) if args.command in ('publication-github-audit', 'post-publication-github-audit')
                  else audit(gh_api, policy, public=args.public or args.command in ('apply-public-controls', 'apply-staged-public-controls')))
        print(json.dumps(report, indent=2))
        return 0 if report['ok'] else 1
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        if args.command in ('publication-github-audit', 'post-publication-github-audit'):
            print('Repository security: publication audit unavailable; details suppressed', file=sys.stderr)
        else:
            print(f'Repository security: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
