#!/usr/bin/env python3
"""Bind an independent GitHub environment approval to a runner-local plan."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
import urllib.error
import urllib.request

MAX_AGE = 1800
API = 'https://api.github.com/repos/CraftedSignal/infrastructure'


def approved(environment, reviews, scope, challenge, actor):
    if scope not in ('shared', 'prod') or not isinstance(environment, dict) or not isinstance(reviews, list):
        return False
    name = 'terraform-review-' + scope
    if environment.get('name') != name or type(environment.get('id')) is not int:
        return False
    users = set()
    rules = environment.get('protection_rules')
    if not isinstance(rules, list):
        return False
    for rule in rules:
        if not isinstance(rule, dict) or rule.get('type') != 'required_reviewers' or rule.get('prevent_self_review') is not True:
            continue
        for reviewer in rule.get('reviewers', []):
            if isinstance(reviewer, dict) and reviewer.get('type') == 'User' and isinstance(reviewer.get('reviewer'), dict):
                identifier = reviewer['reviewer'].get('id')
                if type(identifier) is int:
                    users.add(identifier)
    if not users or type(actor) is not int or not re.fullmatch(r'[0-9a-f]{32}', challenge):
        return False
    for review in reviews:
        if not isinstance(review, dict) or review.get('state') != 'approved' or review.get('comment') != 'approve-plan ' + challenge:
            continue
        user, envs = review.get('user'), review.get('environments')
        if not isinstance(user, dict) or not isinstance(envs, list):
            continue
        uid = user.get('id')
        if type(uid) is not int or uid == actor or uid not in users:
            continue
        if any(isinstance(item, dict) and item.get('id') == environment['id'] and item.get('name') == name for item in envs):
            return True
    return False


def valid_environment(environment, scope):
    if not isinstance(environment, dict) or type(environment.get('id')) is not int:
        return False
    if environment.get('name') != 'terraform-review-' + scope:
        return False
    rules = environment.get('protection_rules')
    if not isinstance(rules, list):
        return False
    for rule in rules:
        if not isinstance(rule, dict) or rule.get('type') != 'required_reviewers' or rule.get('prevent_self_review') is not True:
            continue
        reviewers = rule.get('reviewers')
        if isinstance(reviewers, list) and any(
            isinstance(reviewer, dict) and reviewer.get('type') == 'User'
            and isinstance(reviewer.get('reviewer'), dict)
            and type(reviewer['reviewer'].get('id')) is int for reviewer in reviewers
        ):
            return True
    return False


def review_consumed(environment, reviews):
    if not isinstance(environment, dict) or type(environment.get('id')) is not int or not isinstance(reviews, list):
        raise ValueError('invalid review response')
    name = environment.get('name')
    return any(isinstance(review, dict) and isinstance(review.get('environments'), list)
               and any(isinstance(item, dict) and item.get('id') == environment['id']
                       and item.get('name') == name for item in review['environments'])
               for review in reviews)


def start(plan, record, scope, now):
    if scope not in ('shared', 'prod'):
        raise ValueError('invalid scope')
    data = {'scope': scope, 'created': now, 'challenge': secrets.token_hex(16),
            'digest': hashlib.sha256(plan.read_bytes()).hexdigest()}
    fd = os.open(record, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w', encoding='utf8') as out:
        json.dump(data, out)
    return data['challenge']


def intact(plan, record, scope, now):
    try:
        data = json.loads(record.read_text())
        return (data['scope'] == scope and type(data['created']) is int and
                0 <= now - data['created'] < MAX_AGE and
                bool(re.fullmatch(r'[0-9a-f]{32}', data['challenge'])) and
                hmac.compare_digest(data['digest'], hashlib.sha256(plan.read_bytes()).hexdigest()))
    except (OSError, ValueError, TypeError, KeyError):
        return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise urllib.error.HTTPError('', 403, 'redirect denied', {}, None)


def fetch(path, token):
    request = urllib.request.Request(API + path, headers={
        'Accept': 'application/vnd.github+json', 'Authorization': 'Bearer ' + token,
        'X-GitHub-Api-Version': '2022-11-28'})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=15) as response:
        return json.load(response)


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ('start', 'wait', 'verify') or sys.argv[2] not in ('shared', 'prod'):
        raise ValueError('invalid arguments')
    operation, scope = sys.argv[1:]
    if (os.environ.get('GITHUB_REPOSITORY_ID') != '1477651392' or
        os.environ.get('GITHUB_REPOSITORY') != 'CraftedSignal/infrastructure' or
        os.environ.get('GITHUB_REF') != 'refs/heads/main' or
        os.environ.get('GITHUB_RUN_ATTEMPT') != '1' or
        not re.fullmatch(r'[0-9]+', os.environ.get('GITHUB_RUN_ID', '')) or
        not re.fullmatch(r'[0-9]+', os.environ.get('GITHUB_ACTOR_ID', ''))):
        raise ValueError('invalid run context')
    plan = Path(os.environ['TF_PLAN_FILE'])
    record = Path(os.environ['RUNNER_TEMP']) / ('terraform-review-' + scope + '.json')
    if operation == 'start':
        challenge = start(plan, record, scope, int(time.time()))
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf8') as summary:
            summary.write('\n## Apply approval\nReview the limited plan overview above. '
                          'An independent configured reviewer must approve the pending '
                          f'`terraform-review-{scope}` environment with this exact comment:\n\n'
                          f'`approve-plan {challenge}`\n\n'
                          'The saved plan remains on this runner. Approval expires in 30 minutes.\n')
        print('Approve this exact comment on the pending environment:', flush=True)
        print('approve-plan ' + challenge, flush=True)
        return
    if operation == 'verify':
        if not intact(plan, record, scope, int(time.time())):
            raise ValueError('approval expired or plan changed')
        return
    token = os.environ['GH_TOKEN']
    run = os.environ['GITHUB_RUN_ID']
    actor = int(os.environ['GITHUB_ACTOR_ID'])
    while intact(plan, record, scope, int(time.time())):
        data = json.loads(record.read_text())
        environment = fetch('/environments/terraform-review-' + scope, token)
        if not valid_environment(environment, scope):
            raise ValueError('review environment is not protected')
        reviews = fetch('/actions/runs/' + run + '/approvals', token)
        if approved(environment, reviews, scope, data['challenge'], actor):
            if not intact(plan, record, scope, int(time.time())):
                raise ValueError('plan changed')
            print('Independent review of the runner-local plan was verified.')
            return
        if review_consumed(environment, reviews):
            raise ValueError('review consumed without a matching approval')
        time.sleep(15)
    raise ValueError('approval expired or plan changed')


if __name__ == '__main__':
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError, urllib.error.URLError):
        print('::error::Public Terraform plan approval failed; no plan details are published.', file=sys.stderr)
        sys.exit(1)
