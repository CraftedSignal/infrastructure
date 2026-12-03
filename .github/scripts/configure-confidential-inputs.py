#!/usr/bin/env python3
"""Mask confidential Terraform inputs before any subsequent Actions step runs."""
import json
import os
import secrets
import sys

NAMES = (
    'OPERATOR_ACCESS_CIDRS', 'PROD_MASTER_AUTHORIZED_NETWORKS',
    'BREAKGLASS_USER_EMAILS', 'BREAKGLASS_ALERT_EMAIL',
    'BREAKGLASS_BOOTSTRAP_EXPIRES_AT', 'ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS',
    'STATE_AUDIT_ORG_SINK_WRITER_IDENTITY', 'DOWNLOADS_GITHUB_REPOSITORY_ID',
    'DOWNLOADS_GITHUB_APP_ID', 'DOWNLOADS_GITHUB_INSTALLATION_ID',
    'DOWNLOADS_LICENSES_GITHUB_APP_ID', 'DOWNLOADS_LICENSES_GITHUB_INSTALLATION_ID',
)


def leaves(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from leaves(item)
    elif isinstance(value, str) and value:
        yield value


def mask(value):
    if value:
        print('::add-mask::' + value.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A'))


def main():
    scope = os.environ.get('INPUT_SCOPE', '')
    visibility = os.environ.get('INPUT_VISIBILITY', '')
    if scope not in ('shared', 'prod') or visibility not in ('private', 'public'):
        sys.exit('::error::Invalid confidential input scope')
    values = {name: os.environ.get(name, '') for name in NAMES}
    if visibility == 'public':
        required = (('OPERATOR_ACCESS_CIDRS', 'BREAKGLASS_USER_EMAILS',
                     'ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS') if scope == 'shared'
                    else ('PROD_MASTER_AUTHORIZED_NETWORKS',))
        if any(not values[n] for n in required):
            sys.exit('::error::Required public Terraform input secret is missing')
        if scope == 'shared' and os.environ.get('STATE_AUDIT_VERIFIED') == 'true' and not values['STATE_AUDIT_ORG_SINK_WRITER_IDENTITY']:
            sys.exit('::error::Public Terraform state audit writer secret is missing')
    if visibility == 'public':
        for value in values.values():
            mask(value)
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                continue
            for leaf in leaves(parsed):
                mask(leaf)
                # Downstream JSON may escape the string in Terraform inputs.
                mask(json.dumps(leaf, ensure_ascii=True)[1:-1])
                mask(json.dumps(leaf, ensure_ascii=False)[1:-1])
    exports = dict(values)
    job = os.environ.get('INPUT_JOB', '')
    if job not in ('terraform', 'terraform-prod', 'drift'):
        sys.exit('::error::Invalid confidential input job')
    if job in ('terraform', 'drift'):
        exports['TF_VAR_state_audit_organization_sink_writer_identity'] = values['STATE_AUDIT_ORG_SINK_WRITER_IDENTITY']
        exports['TF_VAR_downloads_github_repository_id'] = values['DOWNLOADS_GITHUB_REPOSITORY_ID']
    if job in ('terraform-prod', 'drift'):
        for name in ('DOWNLOADS_GITHUB_APP_ID', 'DOWNLOADS_GITHUB_INSTALLATION_ID',
                     'DOWNLOADS_LICENSES_GITHUB_APP_ID', 'DOWNLOADS_LICENSES_GITHUB_INSTALLATION_ID'):
            exports['TF_VAR_' + name.lower()] = values[name]
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as output:
        for name, value in exports.items():
            delimiter = 'CONFIDENTIAL_' + secrets.token_hex(24)
            if delimiter in value:
                sys.exit('::error::Unable to safely export confidential Terraform input')
            output.write(f'{name}<<{delimiter}\n{value}\n{delimiter}\n')


if __name__ == '__main__':
    main()
