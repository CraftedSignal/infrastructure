#!/usr/bin/env python3
"""Candidate source gate. See README before integrating into a controller."""
import json
import re
import subprocess
import sys

REPOSITORY = 'CraftedSignal/infrastructure'
REPOSITORY_ID = 1477651392
OWNER_ID = 217312886
GITHUB_ACTIONS_APP_ID = 15368
REQUIRED_CHECKS = frozenset({
    'repository-checks',
    'secret-scan',
    'Manifest and workflow validation',
    'Terraform validation (prod)',
    'Terraform validation (shared)',
})


def gh_api(path, paginate=False):
    command = ['gh', 'api']
    if paginate:
        command.extend(['--paginate', '--slurp'])
    command.append(path)
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return json.loads(result.stdout)


def verify(sha, api):
    if not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise ValueError('source SHA must be a full lowercase commit SHA')
    root = f'repos/{REPOSITORY}'
    repository = api(root)
    if (repository.get('id') != REPOSITORY_ID or repository.get('full_name') != REPOSITORY
            or repository.get('owner', {}).get('id') != OWNER_ID
            or repository.get('default_branch') != 'main' or repository.get('visibility') != 'public'):
        raise ValueError('unexpected source repository identity or default branch')

    def require_main():
        if api(f'{root}/branches/main').get('commit', {}).get('sha') != sha:
            raise ValueError('requested source SHA is not the current main head')

    require_main()
    pages = api(f'{root}/commits/{sha}/check-runs?filter=latest&per_page=100')
    if not isinstance(pages, list):
        raise ValueError('malformed check-run response')
    checks = [check for page in pages for check in page['check_runs']]
    for name in REQUIRED_CHECKS:
        matching = [check for check in checks if check.get('name') == name
                    and (check.get('app') or {}).get('id') == GITHUB_ACTIONS_APP_ID
                    and check.get('head_sha') == sha]
        if not matching:
            raise ValueError(f'missing required GitHub Actions check: {name}')
        if any(check.get('status') != 'completed' for check in matching):
            raise ValueError(f'required GitHub Actions check is still running: {name}')
        latest = max(matching, key=lambda check: (check.get('started_at') or '', check.get('id', 0)))
        if latest.get('status') != 'completed' or latest.get('conclusion') != 'success':
            raise ValueError(f'latest required GitHub Actions check has not succeeded: {name}')
    require_main()
    return sha


def main():
    if len(sys.argv) != 2:
        print('Usage: verify_source.py FULL_SOURCE_SHA', file=sys.stderr)
        return 2
    try:
        sha = verify(sys.argv[1], lambda path: gh_api(path, paginate='/check-runs?' in path))
    except (ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f'source verification failed: {error}', file=sys.stderr)
        return 1
    print(sha)
    return 0


if __name__ == '__main__':
    sys.exit(main())
