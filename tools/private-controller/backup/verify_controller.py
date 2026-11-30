#!/usr/bin/env python3
"""Fail closed unless this is the pinned private controller and workflow."""
import json
import os
import re
import sys


def main():
    try:
        if len(sys.argv) != 3 or any(not re.fullmatch(r'[1-9][0-9]*', value) for value in sys.argv[1:]):
            raise ValueError('controller repository and owner IDs must be pinned positive integers')
        repo_id, owner_id = map(int, sys.argv[1:])
        with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as event_file:
            repository = json.load(event_file)['repository']
        name = os.environ['GITHUB_REPOSITORY']
        sha = os.environ['GITHUB_SHA']
        if (repository['id'] != repo_id or repository['owner']['id'] != owner_id
                or repository['private'] is not True or repository['full_name'] != name
                or os.environ['GITHUB_REPOSITORY_ID'] != str(repo_id)
                or os.environ['GITHUB_REPOSITORY_OWNER_ID'] != str(owner_id)
                or os.environ['GITHUB_REF'] != 'refs/heads/main'
                or os.environ['GITHUB_EVENT_NAME'] not in ('schedule', 'workflow_dispatch')
                or not re.fullmatch(r'[0-9a-f]{40}', sha)
                or os.environ['GITHUB_WORKFLOW_SHA'] != sha
                or os.environ['GITHUB_WORKFLOW_REF'] != f'{name}/.github/workflows/cloudsql-backup-check.yml@refs/heads/main'):
            raise ValueError('unexpected controller identity, workflow, ref, or event')
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f'controller verification failed: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
