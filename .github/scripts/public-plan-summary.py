#!/usr/bin/env python3
"""Summarize approved action classes without exposing Terraform plan data."""
import collections
import json
import sys

# Exact source-controlled allowlist. Unrecognized provider types are aggregated
# into one fixed category and never printed, even when they resemble a type.
CATEGORIES = {
    'Identity and access': frozenset({
        'google_iam_workload_identity_pool', 'google_iam_workload_identity_pool_provider',
        'google_service_account', 'google_service_account_iam_member',
        'google_project_iam_member', 'google_organization_iam_member',
        'google_organization_iam_custom_role', 'google_project_iam_custom_role',
        'google_privileged_access_manager_entitlement', 'google_org_policy_policy',
        'google_project_iam_audit_config', 'google_secret_manager_secret',
        'google_secret_manager_secret_iam_member', 'google_kms_crypto_key',
        'google_kms_crypto_key_iam_member', 'google_kms_key_ring',
        'google_kms_key_ring_iam_member',
    }),
    'Data and storage': frozenset({
        'google_storage_bucket', 'google_storage_bucket_iam_member',
        'google_storage_bucket_iam_binding', 'google_bigquery_dataset',
        'google_bigquery_table', 'google_firestore_database',
        'google_firestore_field', 'google_firestore_index',
    }),
    'Networking and DNS': frozenset({
        'cloudflare_dns_record', 'cloudflare_ruleset', 'cloudflare_zone_setting',
        'google_compute_network', 'google_compute_subnetwork', 'google_compute_firewall',
        'google_compute_security_policy', 'google_compute_address',
        'google_compute_global_address', 'google_compute_backend_service',
        'google_compute_global_forwarding_rule', 'google_compute_url_map',
        'google_compute_target_https_proxy', 'google_compute_managed_ssl_certificate',
        'google_compute_ssl_policy', 'google_compute_router', 'google_compute_router_nat',
        'google_compute_region_network_endpoint_group',
    }),
    'Workloads and messaging': frozenset({
        'google_cloud_run_v2_job', 'google_cloud_run_v2_service', 'google_cloud_scheduler_job',
        'google_pubsub_topic', 'google_pubsub_subscription', 'google_artifact_registry_repository',
        'helm_release', 'kubernetes_manifest', 'kubernetes_namespace_v1',
        'kubernetes_network_policy_v1', 'kubernetes_ingress_v1',
    }),
    'Monitoring and logging': frozenset({
        'google_monitoring_alert_policy', 'google_monitoring_custom_service',
        'google_monitoring_dashboard', 'google_monitoring_notification_channel',
        'google_monitoring_slo', 'google_monitoring_uptime_check_config',
        'google_logging_metric', 'google_logging_organization_sink',
        'google_logging_project_bucket_config', 'google_logging_project_exclusion',
        'google_logging_project_sink',
    }),
}
TYPE_CATEGORY = {name: category for category, names in CATEGORIES.items() for name in names}
HEADERS = ('Create', 'Update', 'Delete', 'Read', 'Replace')
ACTION_COLUMNS = {'create': 0, 'update': 1, 'delete': 2, 'read': 3}
VALID_ACTIONS = {('no-op',), ('create',), ('update',), ('delete',), ('read',),
                 ('create', 'delete'), ('delete', 'create')}
MAX_PLAN_BYTES = 64 * 1024 * 1024


def count(entries):
    if not isinstance(entries, list):
        raise ValueError('invalid plan')
    counts = collections.defaultdict(lambda: [0] * len(HEADERS))
    for item in entries:
        if not isinstance(item, dict) or item.get('mode') not in ('managed', 'data'):
            raise ValueError('invalid resource')
        kind = item.get('type')
        change = item.get('change')
        if not isinstance(kind, str) or not isinstance(change, dict):
            raise ValueError('invalid resource')
        actions = change.get('actions')
        if not isinstance(actions, list) or not all(isinstance(x, str) for x in actions):
            raise ValueError('invalid action')
        actions = tuple(actions)
        if actions not in VALID_ACTIONS:
            raise ValueError('unsupported action')
        if actions == ('no-op',):
            continue
        row = counts[kind if kind in TYPE_CATEGORY else 'Other resources']
        for action in actions:
            row[ACTION_COLUMNS[action]] += 1
        if len(actions) == 2:
            row[4] += 1
    return counts


def render_section(title, counts, empty):
    if not counts:
        return [f'### {title}', '', empty, '']
    out = [f'### {title}', '', '| Resource type | Create | Update | Delete | Read | Replace |',
           '| --- | ---: | ---: | ---: | ---: | ---: |']
    for kind in sorted(counts):
        out.append('| ' + kind + ' | ' + ' | '.join(str(x) for x in counts[kind]) + ' |')
    return out + ['']


def count_outputs(outputs):
    if not isinstance(outputs, dict):
        raise ValueError('invalid outputs')
    counts = [0] * len(HEADERS)
    for change in outputs.values():
        if not isinstance(change, dict):
            raise ValueError('invalid output')
        actions = change.get('actions')
        if not isinstance(actions, list) or not all(isinstance(x, str) for x in actions):
            raise ValueError('invalid output action')
        actions = tuple(actions)
        if actions not in VALID_ACTIONS:
            raise ValueError('unsupported output action')
        if actions == ('no-op',):
            continue
        for action in actions:
            counts[ACTION_COLUMNS[action]] += 1
        if len(actions) == 2:
            counts[4] += 1
    return {'Outputs': counts} if any(counts) else {}


def summarize(plan):
    if (not isinstance(plan, dict) or plan.get('format_version') != '1.2' or
            plan.get('complete') is not True or plan.get('errored') is not False):
        raise ValueError('invalid plan')
    planned = count(plan.get('resource_changes', []))
    drift = count(plan.get('resource_drift', []))
    outputs = count_outputs(plan.get('output_changes', {}))
    lines = ['## Terraform change overview', '',
             'Resource values and identifiers are omitted. Replacement counts are also included in create and delete.', '']
    lines += render_section('Planned changes', planned, 'No planned resource changes.')
    lines += render_section('Observed drift', drift, 'No observed resource drift.')
    lines += render_section('Output changes', outputs, 'No output changes.')
    lines += ['This overview is not a full plan and does not approve an apply.', '']
    return '\n'.join(lines)


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_PLAN_BYTES + 1)
        if len(raw) > MAX_PLAN_BYTES:
            raise ValueError('oversized plan')
        result = summarize(json.loads(raw))
    except (ValueError, TypeError, UnicodeError, RecursionError, KeyError):
        print('Unable to generate a safe Terraform summary.', file=sys.stderr)
        return 1
    print(result, end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
