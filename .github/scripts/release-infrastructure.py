#!/usr/bin/env python3
"""Publish a versioned source snapshot after the exact main commit passes checks."""
import json
import os
from pathlib import Path
import re
import subprocess
import time

REPOSITORY = 'CraftedSignal/infrastructure'
VERSION = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
POLICY = Path(__file__).resolve().parents[1] / 'repository-security.json'


def gh(*args):
    return subprocess.check_output(['gh', *args], text=True).strip()


def git(*args):
    return subprocess.check_output(['git', *args], text=True, stderr=subprocess.PIPE).strip()


def ancestor(older, newer):
    result = subprocess.run(['git', 'merge-base', '--is-ancestor', older, newer],
                            capture_output=True, check=False)
    if result.returncode not in (0, 1):
        raise ValueError('Cannot determine release ancestry; full Git history is required')
    return result.returncode == 0


def main_is_current(revision):
    main_ref = json.loads(gh('api', f'/repos/{REPOSITORY}/git/ref/heads/main'))
    if main_ref['object']['sha'] == revision:
        return True
    print('Skipped: main advanced while this commit was being validated')
    return False


def require_checks(revision, attempts, interval):
    policy = json.loads(POLICY.read_text())
    rule, = [rule for rule in policy['public_ruleset']['rules']
             if rule['type'] == 'required_status_checks']
    required = {(check['context'], check['integration_id'])
                for check in rule['parameters']['required_status_checks']}
    if not required:
        raise ValueError('Release publication requires a nonempty source-check policy')
    for attempt in range(attempts):
        pages = json.loads(gh('api', '--paginate', '--slurp',
                             f'/repos/{REPOSITORY}/commits/{revision}/check-runs?per_page=100&filter=all'))
        latest = {}
        for page in pages:
            for check in page['check_runs']:
                key = (check['name'], check['app']['id'])
                if key in required and check['id'] > latest.get(key, {}).get('id', -1):
                    latest[key] = check
        for check in latest.values():
            if check['status'] == 'completed' and check['conclusion'] != 'success':
                if check['conclusion'] == 'cancelled' and not main_is_current(revision):
                    return False
                raise ValueError(f'Required source check failed: {check["name"]}')
        if required == latest.keys() and all(check['status'] == 'completed' for check in latest.values()):
            return True
        if attempt + 1 < attempts:
            time.sleep(interval)
    raise ValueError('Required source checks are not complete for this commit')


def publish(revision, attempts=20, interval=15):
    if not re.fullmatch(r'[0-9a-f]{40}', revision) or git('rev-parse', 'HEAD') != revision:
        raise ValueError('The checkout must match the validated source SHA')
    if git('rev-parse', '--is-shallow-repository') != 'false':
        raise ValueError('Release publication requires full Git history')
    if not main_is_current(revision) or not require_checks(revision, attempts, interval):
        return
    versions = sorted((tuple(map(int, match.groups())), tag)
                      for tag in git('tag', '--list').splitlines()
                      if (match := VERSION.fullmatch(tag)))
    previous = None
    existing = False
    if versions:
        version, latest = versions[-1]
        latest_sha = git('rev-parse', f'refs/tags/{latest}^{{commit}}')
        if latest_sha == revision:
            tag = latest
            existing = True
            previous = versions[-2][1] if len(versions) > 1 else None
        elif ancestor(latest_sha, revision):
            tag = f'v{version[0]}.{version[1]}.{version[2] + 1}'
            previous = latest
        elif ancestor(revision, latest_sha):
            print('Skipped: a newer source snapshot already has a version tag')
            return
        else:
            raise ValueError('Refusing to publish with divergent release history')
    else:
        tag = 'v0.1.0'

    pages = json.loads(gh('api', '--paginate', '--slurp', f'/repos/{REPOSITORY}/releases?per_page=100'))
    for page in pages:
        for release in page:
            if release['tag_name'] == tag:
                if not existing:
                    raise ValueError('Existing release tag is missing from checkout; refresh tags before retrying')
                if release['draft'] or release['prerelease']:
                    raise ValueError('Existing snapshot is a draft or prerelease; review it before retrying')
                print(f'Skipped: {tag} is already published')
                return
    # GITHUB_TOKEN cannot tag an older workflow revision after main advances.
    # Coalesce superseded pushes instead of requiring a separate write token.
    if not main_is_current(revision):
        return
    command = ['release', 'create', tag, '--repo', REPOSITORY, '--target', revision,
               '--title', tag, '--generate-notes', '--latest', '--notes',
               f'Validated infrastructure source snapshot at {revision}. '
               'Production deployment is approved and verified separately.']
    if existing:
        command.append('--verify-tag')
    if previous:
        command.extend(['--notes-start-tag', previous])
    print(gh(*command))


def main():
    expected = {'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_REPOSITORY_ID': '1477651392',
                'GITHUB_REPOSITORY_OWNER_ID': '217312886',
                'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': 'refs/heads/main'}
    if any(os.environ.get(key) != value for key, value in expected.items()):
        raise SystemExit('Release publication requires a canonical main push')
    publish(os.environ.get('GITHUB_SHA', ''))


if __name__ == '__main__':
    main()
