import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / '.github/scripts/notifier-plan.py'
OLD = 'europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/feed-notifier@sha256:9963a89c8907420795046fe30581522c9133320b190a2cff59ee0ab196c879b5'
NEW = 'europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/feed-notifier@sha256:f57052dec50d85cc41f8c4d951bf0181b60432611baecd0f3ecc12add899f467'
ADDRESS = 'module.feed_notifier.google_cloud_run_v2_service.notifier'


def plan():
    before = {'name': 'feed-notifier-prod', 'project': 'craftedsignal-prod', 'location': 'europe-west1',
              'template': [{'containers': [{'image': OLD, 'env': [{'name': 'MAILER_BACKEND', 'value': 'gmail'}]}]}],
              'ingress': 'INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER', 'latest_ready_revision': 'old', 'etag': 'old'}
    after = copy.deepcopy(before)
    after['template'][0]['containers'][0]['image'] = NEW
    return {'format_version': '1.2', 'complete': True, 'applyable': True, 'errored': False,
            'resource_changes': [{'address': ADDRESS, 'type': 'google_cloud_run_v2_service', 'mode': 'managed',
                                  'provider_name': 'registry.terraform.io/hashicorp/google',
                                  'change': {'actions': ['update'], 'before': before, 'after': after,
                                             'after_unknown': {}, 'replace_paths': []}}], 'output_changes': {}}


class NotifierPlanTest(unittest.TestCase):
    def run_plan(self, value, scope='notifier'):
        return subprocess.run([sys.executable, str(SCRIPT), '--scope', scope], input=json.dumps(value), text=True, capture_output=True)

    def test_exact_image_update(self):
        result = self.run_plan(plan())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'required=true')

    def test_data_reads_and_strict_noops_allowed(self):
        value = plan()
        value['resource_changes'] += [dict(address='data.google_project.prod', mode='data', change={'actions': ['read']}),
                                     dict(address='google_project_service.run', mode='managed', change={'actions': ['no-op'], 'before': {'x': 1}, 'after': {'x': 1}, 'after_unknown': {}})]
        self.assertEqual(self.run_plan(value).returncode, 0)

    def test_other_resource_actions_rejected(self):
        for action in (['create'], ['update'], ['delete'], ['delete', 'create'], ['forget'], ['mystery']):
            value = plan()
            value['resource_changes'].append(dict(address='other', mode='managed', change={'actions': action, 'before': {}, 'after': {}}))
            with self.subTest(action=action):
                self.assertNotEqual(self.run_plan(value).returncode, 0)

    def test_other_config_fields_and_unknowns_rejected(self):
        for field in ('ingress', 'scaling', 'traffic', 'binary_authorization', 'labels'):
            value = plan()
            value['resource_changes'][0]['change']['after'][field] = 'changed'
            with self.subTest(field=field): self.assertNotEqual(self.run_plan(value).returncode, 0)
        value = plan()
        value['resource_changes'][0]['change']['after']['template'][0]['containers'][0]['env'][0]['value'] = 'smtp'
        self.assertNotEqual(self.run_plan(value).returncode, 0)
        value = plan()
        value['resource_changes'][0]['change']['after_unknown'] = {'template': [{'containers': [{'image': True}]}]}
        self.assertNotEqual(self.run_plan(value).returncode, 0)

    def test_only_documented_readonly_computed_revision_unknowns_allowed(self):
        value = plan()
        change = value['resource_changes'][0]['change']
        change['after'].pop('latest_ready_revision')
        change['after']['etag'] = None
        change['after_unknown'] = {'latest_ready_revision': True, 'etag': True}
        self.assertEqual(self.run_plan(value).returncode, 0)
        for field in ('template', 'project', 'client', 'traffic', 'id', 'uri', 'anything'):
            bad = copy.deepcopy(value)
            bad['resource_changes'][0]['change']['after_unknown'][field] = True
            with self.subTest(field=field): self.assertNotEqual(self.run_plan(bad).returncode, 0)

    def test_replacements_wrong_identity_digests_duplicates_missing_and_incomplete_rejected(self):
        for mutate in (
            lambda p: p['resource_changes'][0]['change'].update(actions=['delete', 'create']),
            lambda p: p['resource_changes'][0]['change'].update(replace_paths=[['template']]),
            lambda p: p['resource_changes'][0]['change']['before'].update(name='other'),
            lambda p: p['resource_changes'][0]['change']['after']['template'][0]['containers'][0].update(image=OLD),
            lambda p: p['resource_changes'][0]['change']['before']['template'][0]['containers'][0].update(image=NEW),
            lambda p: p['resource_changes'].append(copy.deepcopy(p['resource_changes'][0])),
            lambda p: p.update(resource_changes=[]),
            lambda p: p.update(complete=False),
            lambda p: p.update(errored=True),
            lambda p: p.update(deferred_changes=[{}]),
            lambda p: p.update(resource_drift=[p['resource_changes'][0]]),
        ):
            value = plan(); mutate(value)
            self.assertNotEqual(self.run_plan(value).returncode, 0)

    def test_outputs_fail_closed(self):
        for output in ({'actions': ['update'], 'before': 1, 'after': 2, 'after_unknown': False},
                       {'actions': ['no-op'], 'before': 1, 'after': None, 'after_unknown': True},
                       {'actions': ['no-op'], 'before': 1, 'after': 2, 'after_unknown': False}):
            value = plan(); value['output_changes'] = {'x': output}
            self.assertNotEqual(self.run_plan(value).returncode, 0)
        value = plan(); value['output_changes'] = {'x': {'actions': ['no-op'], 'before': 'same', 'after': 'same', 'after_unknown': False}}
        self.assertEqual(self.run_plan(value).returncode, 0)

    def test_full_scope_cannot_skip_changed_notifier(self):
        value = plan()
        value['resource_changes'].append(dict(address='other', mode='managed', change={'actions': ['create'], 'before': None, 'after': {}}))
        self.assertEqual(self.run_plan(value, 'full').stdout.strip(), 'required=true')
        value['resource_changes'][0]['change']['after']['template'][0]['containers'][0]['image'] = OLD
        self.assertEqual(self.run_plan(value, 'full').stdout.strip(), 'required=false')
        value['resource_changes'][0]['change']['after']['template'][0]['containers'][0]['image'] = 'unreviewed'
        self.assertNotEqual(self.run_plan(value, 'full').returncode, 0)

    def test_full_scope_rejects_missing_expected_notifier_resource(self):
        value = plan(); value['resource_changes'] = []
        self.assertNotEqual(self.run_plan(value, 'full').returncode, 0)

    def test_full_nochange_plan_does_not_require_artifact(self):
        value = plan(); value['applyable'] = False
        change = value['resource_changes'][0]['change']
        change['actions'] = ['no-op']; change['after'] = copy.deepcopy(change['before'])
        result = self.run_plan(value, 'full')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'required=false')

    def test_each_bounded_computed_unknown_is_only_accepted_as_unknown(self):
        fields = ('conditions', 'etag', 'generation', 'last_modifier', 'latest_created_revision',
                  'latest_ready_revision', 'observed_generation', 'reconciling',
                  'terminal_condition', 'traffic_statuses', 'update_time')
        for field in fields:
            value = plan(); change = value['resource_changes'][0]['change']
            change['before'][field] = 'prior'; change['after'][field] = None
            change['after_unknown'] = {field: True}
            with self.subTest(field=field): self.assertEqual(self.run_plan(value).returncode, 0)
            change['after'][field] = 'changed'
            with self.subTest(known_changed=field): self.assertNotEqual(self.run_plan(value).returncode, 0)

    def test_noop_image_unknown_cannot_bypass_full_scope(self):
        value = plan(); value['resource_changes'][0]['change']['actions'] = ['no-op']
        self.assertNotEqual(self.run_plan(value, 'full').returncode, 0)
        value = plan(); value['resource_changes'][0]['change']['after_unknown'] = {'template': True}
        self.assertNotEqual(self.run_plan(value, 'full').returncode, 0)

if __name__ == '__main__': unittest.main()
