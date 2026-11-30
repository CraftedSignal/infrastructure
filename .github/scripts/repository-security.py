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



def publication_github_audit(api):
    """Read-only pre-transition evidence; never claim cloud/app migration is verified."""
    repository = api('')
    report = {'repository': REPOSITORY, 'private': repository['private'],
              'scope': 'Point-in-time GitHub checks only: GitHub-managed Dependabot jobs can start after this audit; recheck immediately before and after visibility changes. Independently verify cloud federation and app scope',
              'checks': [{'control': 'still-private', 'ok': repository['private'] is True}]}

    def check(name, operation):
        try:
            report['checks'].append({'control': name, 'ok': bool(operation())})
        except (RuntimeError, KeyError, TypeError) as error:
            report['checks'].append({'control': name, 'ok': False, 'unavailable': str(error)})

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

    def no_runs():
        count = api('/actions/runs?per_page=1')['total_count']
        return type(count) is int and count == 0

    def environment_credentials_removed():
        page = api('/environments?per_page=100')
        if page['total_count'] > len(page['environments']):
            raise RuntimeError('Environment inventory is incomplete')
        return all(api('/environments/' + quote(environment['name'], safe='') + '/secrets')['total_count'] == 0
                   for environment in page['environments'])

    def organization_credentials_removed(service):
        endpoint = 'orgs/CraftedSignal/' + service + '/secrets'
        page = api(endpoint + '?per_page=100')
        if (type(page['total_count']) is not int or page['total_count'] != len(page['secrets']) or
                page['total_count'] < 0):
            raise RuntimeError('Organization secret inventory is incomplete or invalid')
        # These two values are public identifiers, not bearer credentials.
        # This reviewed exception is only for Actions, never Dependabot secrets.
        identifiers = {'GCP_WORKLOAD_IDENTITY_PROVIDER', 'GCP_SERVICE_ACCOUNT'} if service == 'actions' else set()
        for secret in page['secrets']:
            if secret['name'] in identifiers:
                continue
            if secret['visibility'] in ('all', 'private'):
                return False
            if secret['visibility'] != 'selected':
                raise RuntimeError('Organization secret visibility is unknown')
            selected = api(endpoint + '/' + quote(secret['name'], safe='') + '/repositories?per_page=100')
            if (type(selected['total_count']) is not int or selected['total_count'] != len(selected['repositories']) or
                    selected['total_count'] < 0):
                raise RuntimeError('Selected secret repository inventory is incomplete or invalid')
            if any(item['id'] == repository['id'] for item in selected['repositories']):
                return False
        return True

    check('privileged-workflows-frozen', frozen)
    # Requiring zero retained runs also implies no queued/waiting/in-progress
    # old private-event job can survive the transition or recreate its outputs.
    check('all-runs-drained-and-historical-records-removed', no_runs)
    check('all-artifacts-removed', lambda: api('/actions/artifacts?per_page=1')['total_count'] == 0)
    check('repository-credentials-removed', lambda: api('/actions/secrets')['total_count'] == 0)
    check('dependabot-credentials-removed', lambda: api('/dependabot/secrets')['total_count'] == 0)
    check('environment-credentials-removed', environment_credentials_removed)
    check('organization-credential-access-removed', lambda: organization_credentials_removed('actions'))
    # Dependabot events can expose their separate org secrets to Actions too.
    # Missing org permission or a truncated selected-repository list blocks publication.
    check('organization-dependabot-credential-access-removed', lambda: organization_credentials_removed('dependabot'))
    # No API snapshot prevents a newly scheduled GitHub-managed job, but a
    # second observation catches runs or workflow changes during this audit.
    check('repository-workflows-still-frozen', frozen)
    check('runs-still-drained', no_runs)
    report['ok'] = all(item['ok'] for item in report['checks'])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='audit',
                        choices=['audit', 'apply-baseline', 'apply-public-controls', 'apply-staged-public-controls', 'publication-github-audit'])
    parser.add_argument('--public', action='store_true', help='Audit staged public-only controls too')
    args = parser.parse_args()
    try:
        policy = load_policy()
        if args.command == 'apply-baseline':
            apply_baseline(gh_api, policy)
        elif args.command == 'apply-public-controls':
            apply_public_controls(gh_api, policy)
        elif args.command == 'apply-staged-public-controls':
            apply_staged_public_controls(gh_api, policy)
        report = (publication_github_audit(gh_api) if args.command == 'publication-github-audit'
                  else audit(gh_api, policy, public=args.public or args.command in ('apply-public-controls', 'apply-staged-public-controls')))
        print(json.dumps(report, indent=2))
        return 0 if report['ok'] else 1
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        print(f'Repository security: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
